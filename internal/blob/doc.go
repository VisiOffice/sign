// Package blob stores files: local disk, S3-compatible object storage, and VisiOffice Drive.
// Every object is recorded with its SHA-256 and checked on read; finished files are write-once.
package blob
