// Command devserver runs the web UI against the fake controller. Development
// and visual checks only; it is not part of any release binary.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"blind-compass/internal/server"
	"blind-compass/internal/server/servertest"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	token := flag.String("setup-token", "dev-setup-token", "first-run setup token")
	scenario := flag.String("scenario", "ok", "state to show: "+strings.Join(servertest.Scenarios, ", "))
	flag.Parse()
	if err := run(*addr, *token, *scenario); err != nil {
		log.Fatal(err)
	}
}

func run(addr, token, scenario string) error {
	cfg, err := servertest.ScenarioConfig(scenario)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "bc-devserver-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	fake, err := servertest.New(dir)
	if err != nil {
		return err
	}
	defer fake.Close()
	fake.SetScenario(scenario)
	if err := fake.Seed(cfg); err != nil {
		return err
	}
	srv, err := server.New(server.Options{Controller: fake, Vault: fake.Vault, SetupToken: token})
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	fmt.Printf("http://%s/ setup token: %s\n", l.Addr(), token)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		tick := time.NewTicker(1500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				srv.Close()
				return
			case <-tick.C:
				fake.Tick()
			}
		}
	}()
	return srv.Serve(l)
}
