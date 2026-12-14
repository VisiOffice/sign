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
	// Lock selects the required bucket protection: object-lock, bucket-rules or none.
	Lock string
	// LockMode is "governance" or "compliance", used with object-lock.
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
// In object-lock mode Lock sets per-object retention. In bucket-rules mode the provider
// protects new objects under the configured rule. Tracked also enforces locks in VisiSign.
type S3 struct {
	client        *s3.Client
	bucket        string
	objectLock    bool
	lockMode      types.ObjectLockRetentionMode
	lockRetention time.Duration
}

// NewS3 verifies the configured protection before returning a usable store.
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

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	switch cfg.Lock {
	case "none":
	case "object-lock":
		out, err := s.client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: aws.String(s.bucket)})
		if err != nil {
			return nil, fmt.Errorf("blob: storage.lock=object-lock: checking bucket %q: %w", s.bucket, probeError(err))
		}
		if out.ObjectLockConfiguration == nil || out.ObjectLockConfiguration.ObjectLockEnabled != types.ObjectLockEnabledEnabled {
			return nil, fmt.Errorf("blob: storage.lock=object-lock requires Object Lock enabled on bucket %q", s.bucket)
		}
		s.objectLock = true
	case "bucket-rules":
		for _, prefix := range []string{"finished/", "documents/", "imports/"} {
			if err := s.checkBucketRules(ctx, prefix); err != nil {
				return nil, fmt.Errorf("blob: storage.lock=bucket-rules: checking %s in bucket %q: %w", prefix, s.bucket, err)
			}
		}
	default:
		return nil, errors.New("blob: storage.lock must be object-lock, bucket-rules or none")
	}
	return s, nil
}

// Provider error messages can contain credential IDs or signing details.
func probeError(err error) error {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return fmt.Errorf("S3 returned %s (HTTP %d)", apiErr.ErrorCode(), httpStatus(err))
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return errors.New("could not obtain an S3 response")
}

func refusedByBucketRule(err error) bool {
	var apiErr smithy.APIError
	return httpStatus(err) == http.StatusConflict && errors.As(err, &apiErr) && apiErr.ErrorCode() == "ObjectLockedByBucketPolicy"
}

func (s *S3) checkBucketRules(ctx context.Context, prefix string) error {
	// An unconditional write tests the provider directly. Put and Delete on the Store
	// enforce VisiSign's own safeguards, which cannot establish provider retention.
	key := prefix + "_lock-canary/probe"
	_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(s.bucket), Key: aws.String(key), Body: strings.NewReader("1"),
	})
	if refusedByBucketRule(err) {
		return nil // An earlier start created the canary and R2 refused the overwrite.
	}
	if err != nil {
		return fmt.Errorf("writing canary %s: %w", key, probeError(err))
	}
	_, err = s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)})
	if refusedByBucketRule(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("deleting canary %s: %w", key, probeError(err))
	}
	return fmt.Errorf("bucket allowed deletion of %s (configure a bucket lock rule covering %s)", key, prefix)
}

// ObjectLock reports whether this store applies per-object S3 retention.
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
