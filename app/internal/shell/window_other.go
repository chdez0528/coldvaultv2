//go:build !windows

package shell

import "fmt"

func Window(title, url string, w, h int) { fmt.Println(title, url); select {} }
func OpenLink(url string) error          { fmt.Println("open", url); return nil }
func Alert(title, msg string)            { fmt.Println(title+":", msg) }
