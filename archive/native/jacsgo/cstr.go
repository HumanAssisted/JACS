package jacs

/*
#include <stdlib.h>
*/
import "C"
import (
	"strings"
	"unsafe"
)

// cString copies s into a C string and returns it together with a free func.
// Always call the returned func (defer it) after the C call returns.
//
// A C string ends at its first NUL byte, so the native library would sign,
// hash or verify only the text before it. Such text is refused instead.
func cString(s string) (*C.char, func(), error) {
	if strings.IndexByte(s, 0) >= 0 {
		return nil, func() {}, errNulByte
	}
	c := C.CString(s)
	return c, func() { C.free(unsafe.Pointer(c)) }, nil
}

// cStringOpt is the optional-pointer variant: nil -> (nil, no-op free).
func cStringOpt(s *string) (*C.char, func(), error) {
	if s == nil {
		return nil, func() {}, nil
	}
	return cString(*s)
}

// cBool is 1 for true and 0 for false.
func cBool(b bool) C.int {
	if b {
		return 1
	}
	return 0
}

// cGoString copies a C string back into a Go string.
//
// It exists so that tests (which live in the same package and therefore cannot
// `import "C"` themselves — cgo is unsupported in in-package _test.go files,
// see golang/go#4030) can read back values produced by cString/cStringOpt.
func cGoString(c *C.char) string {
	return C.GoString(c)
}
