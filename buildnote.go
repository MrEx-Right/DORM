package main

// The last part of what the buildnote package does: Go compiles package main
// again whenever anything in DORM changed, and then links the program, which
// takes up to half a minute without a word. This note comes right before that.

/*
#line 1 "DORM"
#pragma message "Putting DORM together, this takes up to a minute. It starts by itself, please wait."
*/
import "C"
