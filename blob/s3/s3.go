// Package s3 registers a blob driver for S3-compatible stores, selected by
// URLs of the form
//
//	s3://bucket[/prefix]?region=REGION&endpoint=URL&path_style=true
//
// region, endpoint and path_style are optional; endpoint and path_style are
// for stores other than AWS S3, such as MinIO. Credentials come from the
// default AWS chain (environment, shared config, instance or task role) and
// are never part of the URL.
package s3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"github.com/edgar4/inkless/blob"
)

func init() { blob.Register("s3", Open) }

type store struct {
	c      *awss3.Client
	bucket string
	prefix string
}

// Open opens the bucket named by u.
func Open(ctx context.Context, u string) (blob.Store, error) {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" || p.User != nil {
		return nil, errors.New("s3: URL must be s3://bucket[/prefix] without credentials")
	}
	q := p.Query()
	for k := range q {
		if k != "region" && k != "endpoint" && k != "path_style" {
			return nil, fmt.Errorf("s3: unknown URL parameter %q", k)
		}
	}
	pathStyle := false
	if v := q.Get("path_style"); v != "" {
		if pathStyle, err = strconv.ParseBool(v); err != nil {
			return nil, errors.New("s3: path_style must be true or false")
		}
	}
	var opts []func(*config.LoadOptions) error
	if r := q.Get("region"); r != "" {
		opts = append(opts, config.WithRegion(r))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("s3: load AWS config: %w", err)
	}
	c := awss3.NewFromConfig(cfg, func(o *awss3.Options) {
		if e := q.Get("endpoint"); e != "" {
			o.BaseEndpoint = aws.String(e)
		}
		o.UsePathStyle = pathStyle
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	prefix := strings.Trim(p.Path, "/")
	if prefix != "" {
		prefix += "/"
	}
	return &store{c: c, bucket: p.Host, prefix: prefix}, nil
}

func notFound(err error) bool {
	var e smithy.APIError
	return errors.As(err, &e) && (e.ErrorCode() == "NoSuchKey" || e.ErrorCode() == "NotFound")
}

func (s *store) Put(ctx context.Context, key string, data []byte) error {
	if err := blob.ValidKey(key); err != nil {
		return err
	}
	_, err := s.c.PutObject(ctx, &awss3.PutObjectInput{
		Bucket: &s.bucket, Key: aws.String(s.prefix + key), Body: bytes.NewReader(data),
		ContentType: aws.String("application/octet-stream"),
	})
	if err != nil {
		return fmt.Errorf("s3: put object: %w", err)
	}
	return nil
}

func (s *store) Walk(ctx context.Context, fn func(key string, written time.Time) error) error {
	pages := awss3.NewListObjectsV2Paginator(s.c, &awss3.ListObjectsV2Input{Bucket: &s.bucket, Prefix: aws.String(s.prefix + "sha256/")})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("s3: list objects: %w", err)
		}
		for _, o := range page.Contents {
			key := strings.TrimPrefix(aws.ToString(o.Key), s.prefix)
			if blob.ValidKey(key) != nil || o.LastModified == nil {
				continue
			}
			if err := fn(key, *o.LastModified); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *store) Delete(ctx context.Context, key string) error {
	if err := blob.ValidKey(key); err != nil {
		return err
	}
	if _, err := s.c.DeleteObject(ctx, &awss3.DeleteObjectInput{Bucket: &s.bucket, Key: aws.String(s.prefix + key)}); err != nil {
		return fmt.Errorf("s3: delete object: %w", err)
	}
	return nil
}

func (s *store) Get(ctx context.Context, key string) ([]byte, error) {
	if err := blob.ValidKey(key); err != nil {
		return nil, err
	}
	out, err := s.c.GetObject(ctx, &awss3.GetObjectInput{Bucket: &s.bucket, Key: aws.String(s.prefix + key)})
	if notFound(err) {
		return nil, blob.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("s3: get object: %w", err)
	}
	defer func() { _ = out.Body.Close() }()
	return blob.ReadAll(out.Body)
}
