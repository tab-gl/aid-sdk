// Device sign-in CLI example (RFC 8628).
//
//	go run ./examples/go-cli
//
// Prints the grouped code for the person to type at the verification URI,
// then polls until approval. See docs/DEVICE-FLOW.md for the full exchange.
package main

import (
	"context"
	"fmt"
	"os"

	aceid "github.com/tab-gl/aid-sdk/go"
)

func main() {
	ctx := context.Background()
	client, err := aceid.NewClient(aceid.Config{
		Issuer:      "https://identity.ace-base.cc",
		ClientID:    "your-public-client-id",
		RedirectURI: "http://127.0.0.1:8080/callback",
		Storage:     aceid.NewFileStorage(os.ExpandEnv("$HOME/.config/myapp/ace-id.json")),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer client.Close()

	session := client.GetSession()
	if session == nil {
		device, err := client.RequestDeviceAuthorization(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("Type this code at %s: %s\n", device.VerificationURI, device.FormattedUserCode)
		fmt.Printf("Or open: %s\n", device.VerificationURIComplete)
		session2, err := client.PollDeviceToken(ctx, device, &aceid.DevicePollOptions{
			OnPoll: func(u aceid.DevicePollUpdate) { fmt.Printf("[%s] waiting…\n", u.Status) },
		})
		if err != nil {
			// access_denied (person said no) / expired_token (code lapsed):
			// both are typed — offer a fresh code by re-running.
			fmt.Fprintln(os.Stderr, "Device sign-in did not complete:", err)
			os.Exit(1)
		}
		session = &session2
	}

	identity := session.User.Email
	if identity == "" {
		identity = session.User.Sub
	}
	fmt.Printf("Signed in as %s\n", identity)
}
