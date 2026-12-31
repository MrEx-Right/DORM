//go:build !cgo

package buildnote

// Without a C compiler Go leaves SQLite out, and DORM would only fail minutes
// later, when it opens its database. This line does not compile on purpose:
// its name is the error message.
var _ = DORM_needs_a_C_compiler__install_gcc_and_try_again
