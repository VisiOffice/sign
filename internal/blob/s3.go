package blob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// S3Config configures an S3-compatible bucket (AWS, R2, B2, MinIO, …).
type S3Config struct {
	Endpoint        string // empty for AWS
	Bucket          string
	Region          string // default us-east-1
	AccessKeyID     string
	SecretAccessKey string
	PathStyle       bool
	// LockMode is "governance" or "compliance", used when the bucket has Object Lock.
	LockMode string
	// LockRetention is how long Object Lock retention lasts. Default 10 years.
	LockRetention time.Duration
	// HTTPClient is optional (tests).
	HTTPClient *http.Client
}

// S3 stores objects in an S3-compatible bucket.
//
// Put sends If-None-Match: * so the service refuses to overwrite an existing key; it also checks
// with HEAD first for services that ignore that header. The body is buffered in memory, because
// S3 needs the length up front and the container image has no temp directory.
//
// Lock sets Object Lock retention when the bucket has Object Lock enabled (detected by NewS3).
// Otherwise the backend itself cannot make an object permanent: wrap it with Tracked so the lock
// is recorded in the database and deletes are refused there.
type S3 struct {
	client        *s3.Client
	bucket        string
	objectLock    bool
	lockMode      types.ObjectLockRetentionMode
	lockRetention time.Duration
}

// NewS3 connects to the bucket and detects whether it has Object Lock enabled. Network errors
// fail; an API error from the Object Lock query (not configured, not supported, not allowed)
// means no Object Lock.
func NewS3(ctx context.Context, cfg S3Config) (*S3, error) {
	if cfg.Bucket == "" {
		return nil, errors.New("blob: s3 bucket is empty")
	}
	region := cfg.Region
	if region == "" {
		region = "us-east-1"
	}
	opts := s3.Options{
		Region:       region,
		Credentials:  credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		UsePathStyle: cfg.PathStyle,
		// Default CRC trailers are not understood by every S3-compatible service; we verify
		// SHA-256 ourselves on every read.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	}
	if cfg.Endpoint != "" {
		opts.BaseEndpoint = aws.String(cfg.Endpoint)
	}
	if cfg.HTTPClient != nil {
		opts.HTTPClient = cfg.HTTPClient
	}
	s := &S3{
		client:        s3.New(opts),
		bucket:        cfg.Bucket,
		lockMode:      types.ObjectLockRetentionModeGovernance,
		lockRetention: cfg.LockRetention,
	}
	if strings.EqualFold(cfg.LockMode, "compliance") {
		s.lockMode = types.ObjectLockRetentionModeCompliance
	}
	if s.lockRetention <= 0 {
		s.lockRetention = 10 * 365 * 24 * time.Hour
	}

	out, err := s.client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String(cfg.Bucket)})
	var apiErr smithy.APIError
	switch {
	case err == nil:
		s.objectLock = out.ObjectLockConfiguration != nil &&
			out.ObjectLockConfiguration.ObjectLockEnabled == types.ObjectLockEnabledEnabled
	case errors.As(err, &apiErr) && apiErr.ErrorCode() == "NoSuchBucket":
		return nil, fmt.Errorf("blob: s3 bucket %q does not exist", cfg.Bucket)
	case errors.As(err, &apiErr):
		s.objectLock = false
	default:
		return nil, fmt.Errorf("blob: connecting to s3: %w", err)
	}
	return s, nil
}

// ObjectLock reports whether the bucket has Object Lock enabled.
func (s *S3) ObjectLock() bool { return s.objectLock }

func httpStatus(err error) int {
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		return re.HTTPStatusCode()
	}
	return 0
}

func isNotFound(err error) bool {
	var nsk *types.NoSuchKey
	var nf *types.NotFound
	return errors.As(err, &nsk) || errors.As(err, &nf) || httpStatus(err) == http.StatusNotFound
}

// Put implements Store.
func (s *S3) Put(ctx context.Context, key string, r io.Reader, contentType string) (Info, error) {
	if err := ValidateKey(key); err != nil {
		return Info{}, err
	}
	if _, err := s.head(ctx, key); err == nil {
		return Info{}, ErrExists
	} else if !errors.Is(err, ErrNotFound) {
		return Info{}, err
	}

	hr := newHashingReader(ctx, r)
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, hr); err != nil {
		return Info{}, fmt.Errorf("blob: reading upload for %s: %w", key, err)
	}
	in := &s3.PutObjectInput{
		Bucket:        aws.String(s.bucket),
		Key:           aws.String(key),
		Body:          bytes.NewReader(buf.Bytes()),
		ContentLength: aws.Int64(int64(buf.Len())),
		IfNoneMatch:   aws.String("*"),
	}
	if contentType != "" {
		in.ContentType = aws.String(contentType)
	}
	if _, err := s.client.PutObject(ctx, in); err != nil {
		// 412: key exists. 409: a concurrent conditional write to the same key won.
		if st := httpStatus(err); st == http.StatusPreconditionFailed || st == http.StatusConflict {
			return Info{}, ErrExists
		}
		return Info{}, fmt.Errorf("blob: s3 put %s: %w", key, err)
	}
	return Info{Key: key, SHA256: hr.sum(), Size: hr.n}, nil
}

// Get implements Store.
func (s *S3) Get(ctx context.Context, key, wantSHA256 string) (io.ReadCloser, error) {
	if err := validateSHA256(wantSHA256); err != nil {
		return nil, err
	}
	if err := ValidateKey(key); err != nil {
		return nil, err
	}
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)})
	if err != nil {
		if isNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("blob: s3 get %s: %w", key, err)
	}
	return newVerifyingReader(out.Body, wantSHA256), nil
}

// Lock implements Store. With Object Lock it sets retention on the object; without, it only
// checks that the object exists (Tracked records the lock).
func (s *S3) Lock(ctx context.Context, key string) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	if _, err := s.head(ctx, key); err != nil {
		return err
	}
	if !s.objectLock {
		return nil
	}
	until := time.Now().Add(s.lockRetention).UTC()
	_, err := s.client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket:    aws.String(s.bucket),
		Key:       aws.String(key),
		Retention: &types.ObjectLockRetention{Mode: s.lockMode, RetainUntilDate: &until},
	})
	if err != nil {
		return fmt.Errorf("blob: s3 lock %s: %w", key, err)
	}
	return nil
}

// Delete implements Store. Objects under Object Lock retention or legal hold are refused.
func (s *S3) Delete(ctx context.Context, key string) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	h, err := s.head(ctx, key)
	if err != nil {
		return err
	}
	if (h.ObjectLockRetainUntilDate != nil && h.ObjectLockRetainUntilDate.After(time.Now())) ||
		h.ObjectLockLegalHoldStatus == types.ObjectLockLegalHoldStatusOn {
		return ErrLocked
	}
	if _, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)}); err != nil {
		return fmt.Errorf("blob: s3 delete %s: %w", key, err)
	}
	return nil
}

func (s *S3) head(ctx context.Context, key string) (*s3.HeadObjectOutput, error) {
	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)})
	if err != nil {
		if isNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("blob: s3 head %s: %w", key, err)
	}
	return out, nil
}
