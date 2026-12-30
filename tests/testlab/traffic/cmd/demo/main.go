// Command demo is `mise run demo`: it serves the made-up websites, runs schild in front of them,
// sends everyday traffic, and plays the scenes in a loop. A presenter plays one at any time by
// typing its number, with --manual only so. Everything stays on this machine. With --play it plays
// the scenes once and checks what the gateway did.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/deutschland-schild/schild/testlab/internal/dashboard_api"
	"github.com/deutschland-schild/schild/testlab/traffic/internal/demo"
)

// TEST ONLY: the dashboard of the demo listens on this machine and shows made-up visitors.
const dashboardPassword = "schild-demo-passwort"

// Between two scenes of the loop, so that each stands out in the charts.
const pauseBetweenScenes = 20 * time.Second

type presentation struct {
	sender     *demo.Sender
	dashboard  *dashboard_api.Client
	gateway    *demo.Gateway
	scenes     []demo.Scene
	background demo.Tally
	seed       int64
	played     atomic.Int64
}

func main() {
	schild := flag.String("schild", "", "the program schild")
	caddyfile := flag.String("caddyfile", "", "config of the demo")
	logFile := flag.String("log", "", "file for what schild logs")
	seed := flag.Int64("seed", 42, "the same seed gives the same traffic")
	play := flag.String("play", "", "play these scenes, check what schild did, and end: all, or names with commas")
	manual := flag.Bool("manual", false, "play a scene only when its number is typed")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, *schild, *caddyfile, *logFile, *seed, *play, *manual)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "demo:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, schild, caddyfile, logFile string, seed int64, play string, manual bool) error {
	toCheck, err := selectScenes(play)
	if err != nil {
		return err
	}
	if err := serveWebsites(); err != nil {
		return err
	}
	p := &presentation{scenes: demo.Scenes(), seed: seed, dashboard: dashboard_api.NewClient("dashboard", "http://"+demo.DashboardAddress)}
	if p.sender, err = demo.NewSender(demo.GatewayAddress); err != nil {
		return err
	}
	fmt.Println("starting schild ...")
	if p.gateway, err = demo.StartGateway(ctx, schild, caddyfile, logFile); err != nil {
		return err
	}
	defer p.gateway.Stop()
	if err := p.logIn(ctx); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	backgroundEnded := make(chan struct{})
	go func() {
		defer close(backgroundEnded)
		p.sender.Play(ctx, demo.Background(seed), &p.background)
	}()
	defer func() { cancel(); <-backgroundEnded }()

	if play != "" {
		return p.check(ctx, toCheck)
	}
	if !manual {
		go p.playInLoop(ctx)
	}
	return p.present(ctx)
}

func selectScenes(play string) ([]demo.Scene, error) {
	all := demo.Scenes()
	if play == "" || play == "all" {
		return all, nil
	}
	var out []demo.Scene
	for name := range strings.SplitSeq(play, ",") {
		i := slices.IndexFunc(all, func(s demo.Scene) bool { return s.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("no scene %q", name)
		}
		out = append(out, all[i])
	}
	return out, nil
}

func serveWebsites() error {
	for _, website := range demo.Websites() {
		listener, err := net.Listen("tcp", website.Listen)
		if err != nil {
			return fmt.Errorf("%s: %w", website.Name, err)
		}
		server := &http.Server{Handler: website.Handler, ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = server.Serve(listener) }() // until the program ends
	}
	return nil
}

// logIn sets the first password, or logs in when the state folder has one from an earlier demo.
func (p *presentation) logIn(ctx context.Context) error {
	code, codeErr := p.gateway.SetupCode(ctx)
	if err := p.dashboard.LoginGateway(code, dashboardPassword); err != nil {
		return errors.Join(err, codeErr)
	}
	return nil
}

func (p *presentation) present(ctx context.Context) error {
	p.printMenu()
	lines := make(chan string)
	go func() {
		// The end of the input does not end the demo, Ctrl-C does.
		for in := bufio.NewScanner(os.Stdin); in.Scan(); {
			lines <- strings.TrimSpace(in.Text())
		}
	}()
	for {
		select {
		case <-ctx.Done():
			fmt.Println("\nstopping ...")
			return nil
		case <-p.gateway.Ended():
			return errors.New("schild has ended, see its log")
		case line := <-lines:
			n, err := strconv.Atoi(line)
			if err != nil || n < 1 || n > len(p.scenes) {
				p.printMenu()
				continue
			}
			// Not waited for, so that the presenter can start the next one.
			go p.show(ctx, n)
		}
	}
}

// playInLoop shows every scene in its order, again and again until ctx ends.
func (p *presentation) playInLoop(ctx context.Context) {
	for {
		for i := range p.scenes {
			select {
			case <-ctx.Done():
				return
			case <-time.After(pauseBetweenScenes):
			}
			p.show(ctx, i+1)
		}
	}
}

// show plays the scene with this number and says in the terminal what there is to see.
func (p *presentation) show(ctx context.Context, number int) {
	scene := p.scenes[number-1]
	fmt.Printf("\n%d  %s\n   %s\n", number, scene.Title, scene.Hint)
	tally := p.play(ctx, scene, p.nextSeed())
	if ctx.Err() == nil {
		fmt.Printf("   %s: %s\n", scene.Name, tally)
	}
}

func (p *presentation) printMenu() {
	fmt.Printf("\nDashboard  http://%s  password %s\n", demo.DashboardAddress, dashboardPassword)
	_, port, _ := net.SplitHostPort(demo.GatewayAddress)
	for _, website := range demo.Websites() {
		fmt.Printf("Website    http://%s:%s  is %s\n", website.Alias, port, website.Name)
	}
	fmt.Println()
	for i, scene := range p.scenes {
		fmt.Printf("%3d  %s\n", i+1, scene.Title)
	}
	fmt.Printf("\nVisitors are on their way. Number and Enter plays a scene now, Ctrl-C ends the demo.\n")
}

// nextSeed gives every scene other clients than the one before.
func (p *presentation) nextSeed() int64 {
	return p.seed + p.played.Add(1)
}

func (p *presentation) play(ctx context.Context, scene demo.Scene, seed int64) *demo.Tally {
	tally := &demo.Tally{}
	p.sender.Play(ctx, slices.Values(scene.Steps(seed)), tally)
	return tally
}

// check plays the scenes one after the other and compares what the gateway did with what the
// scenes say about it.
func (p *presentation) check(ctx context.Context, scenes []demo.Scene) error {
	var wrong []error
	for _, scene := range scenes {
		started := time.Now()
		tally := p.play(ctx, scene, p.nextSeed())
		if err := ctx.Err(); err != nil {
			return err
		}
		err := p.compare(scene, tally, started)
		if err != nil {
			err = fmt.Errorf("%s: %w", scene.Name, err)
			wrong = append(wrong, err)
		}
		fmt.Printf("%-5s %-10s %4.0fs  %s\n", map[bool]string{true: "ok", false: "WRONG"}[err == nil], scene.Name, time.Since(started).Seconds(), tally)
	}
	fmt.Printf("everyday traffic: %s\n", &p.background)
	if blocked := p.background.Count(403) + p.background.Count(429); blocked > 0 {
		wrong = append(wrong, fmt.Errorf("everyday traffic: %d requests were blocked", blocked))
	}
	if failed, err := p.background.Failed(); failed > 0 {
		wrong = append(wrong, fmt.Errorf("everyday traffic: %d requests failed: %w", failed, err))
	}
	return errors.Join(wrong...)
}

func (p *presentation) compare(scene demo.Scene, tally *demo.Tally, started time.Time) error {
	if failed, err := tally.Failed(); failed > 0 {
		return fmt.Errorf("%d requests failed: %w", failed, err)
	}
	if got := tally.Count(scene.Expect.Status); got < scene.Expect.AtLeast {
		return fmt.Errorf("%d answers with status %d, want at least %d", got, scene.Expect.Status, scene.Expect.AtLeast)
	}
	if scene.Expect.Scenario == "" {
		return nil
	}
	return p.waitForHit(scene.Expect.Scenario, started)
}

// waitForHit waits until the dashboard lists the scenario: events are stored in the background.
func (p *presentation) waitForHit(scenario string, since time.Time) error {
	path := "/behaviour/hits?scenario=" + scenario + "&from=" + since.UTC().Format("2006-01-02T15:04:05Z")
	for range 20 {
		var page struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		if _, err := p.dashboard.Do(http.MethodGet, path, nil, &page); err != nil {
			return err
		}
		if len(page.Items) > 0 {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("the dashboard lists no %s", scenario)
}
