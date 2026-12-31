// Package buildnote tells whoever types "go run ." that DORM is compiling.
//
// The first build takes minutes, and Go prints nothing until DORM itself
// runs, so it looks stuck. Go does pass on what the C compiler says, and
// DORM needs that one anyway (SQLite is written in C): the note below appears
// some seconds into the build. After that it comes from Go's build cache and
// is silent; buildnote.go in package main covers later builds.
//
// The #line gives the note a readable origin instead of a source excerpt.
package buildnote

/*
#line 1 "DORM"
#pragma message "Compiling DORM for the first time. This takes a few minutes, please wait. Later starts are much faster."
*/
import "C"
