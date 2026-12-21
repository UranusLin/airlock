// goclient fetches one URL with Go's own network stack (pure-Go resolver,
// static binary) and ignores HTTP_PROXY, HTTPS_PROXY and ALL_PROXY: a
// program that does not cooperate with proxy settings. It prints the HTTP
// status and up to 4 KiB of the body.
//
//	goclient https://api.ipify.org
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: goclient <url>")
		os.Exit(2)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: nil},
		Timeout:   30 * time.Second,
	}
	resp, err := client.Get(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	fmt.Printf("%d %s\n", resp.StatusCode, body)
}
