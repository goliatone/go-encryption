// Package model shares typed field operations between generated mappers and SQL stores.
package model

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"reflect"
	"time"

	enc "github.com/goliatone/go-encryption"
)

// Value deliberately excludes implicit conversions. A nil slice or pointer,
// or an invalid NullString, represents SQL NULL.
type Value interface {
	string | *string | sql.NullString | []byte | json.RawMessage | time.Time | *time.Time
}

func valueType(t reflect.Type) (enc.Type, bool, error) {
	switch t {
	case reflect.TypeFor[string]():
		return enc.String, false, nil
	case reflect.TypeFor[*string](), reflect.TypeFor[sql.NullString]():
		return enc.String, true, nil
	case reflect.TypeFor[[]byte]():
		return enc.Bytes, true, nil
	case reflect.TypeFor[json.RawMessage]():
		return enc.JSON, true, nil
	case reflect.TypeFor[time.Time]():
		return enc.Time, false, nil
	case reflect.TypeFor[*time.Time]():
		return enc.Time, true, nil
	default:
		return 0, false, enc.ErrUnsupported
	}
}

// Time v1 uses RFC3339Nano with UTC or an unnamed fixed minute offset.
// Named zones, local rules and monotonic readings cannot round-trip.
func encodeTime(t time.Time) ([]byte, error) {
	_, offset := t.Zone()
	if t.Year() < 0 || t.Year() > 9999 || offset%60 != 0 || offset <= -86400 || offset >= 86400 || t != t.Round(0) {
		return nil, enc.ErrInvalidData
	}
	if t.Location() != time.UTC && (t.Location().String() != "" || offset == 0) {
		return nil, enc.ErrInvalidData
	}
	return t.AppendFormat(nil, time.RFC3339Nano), nil
}

func decodeTime(b []byte) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, string(b))
	if err != nil {
		return time.Time{}, enc.ErrInvalidData
	}
	_, offset := t.Zone()
	if offset != 0 {
		t = t.In(time.FixedZone("", offset))
	} else {
		t = t.UTC()
	}
	canonical, err := encodeTime(t)
	if err != nil || !bytes.Equal(canonical, b) {
		return time.Time{}, enc.ErrInvalidData
	}
	return t, nil
}

func encodeString(s string, max int) ([]byte, error) {
	if len(s) > max {
		return nil, enc.ErrInvalidData
	}
	return []byte(s), nil
}

func encodeValue[T Value](v T, max int) ([]byte, error) {
	switch x := any(v).(type) {
	case string:
		return encodeString(x, max)
	case *string:
		if x != nil {
			return encodeString(*x, max)
		}
	case sql.NullString:
		if x.Valid {
			return encodeString(x.String, max)
		}
	case []byte:
		return x, nil
	case json.RawMessage:
		if x != nil && (len(x) > max || !json.Valid(x)) {
			return nil, enc.ErrInvalidData
		}
		return x, nil
	case time.Time:
		return encodeTime(x)
	case *time.Time:
		if x != nil {
			return encodeTime(*x)
		}
	}
	return nil, nil
}

func decodeValue[T Value](b []byte) (T, error) {
	var v T
	switch dst := any(&v).(type) {
	case *string:
		*dst = string(b)
	case **string:
		s := string(b)
		*dst = &s
	case *sql.NullString:
		*dst = sql.NullString{String: string(b), Valid: true}
	case *[]byte:
		*dst = append([]byte{}, b...)
	case *json.RawMessage:
		if !json.Valid(b) {
			return v, enc.ErrInvalidData
		}
		*dst = bytes.Clone(b)
	case *time.Time:
		t, err := decodeTime(b)
		if err != nil {
			return v, err
		}
		*dst = t
	case **time.Time:
		t, err := decodeTime(b)
		if err != nil {
			return v, err
		}
		*dst = &t
	}
	return v, nil
}

// Copy detaches mutable ordinary values when crossing the private row boundary.
func Copy[T Value](v T) T {
	out := v
	switch p := any(&out).(type) {
	case *[]byte:
		*p = bytes.Clone(*p)
	case *json.RawMessage:
		*p = bytes.Clone(*p)
	case **string:
		if *p != nil {
			x := **p
			*p = &x
		}
	case **time.Time:
		if *p != nil {
			x := **p
			*p = &x
		}
	}
	return out
}
