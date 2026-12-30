// Package demo is what `mise run demo` shows: made-up websites, simulated visitors, bots and
// attackers, and the scenes a presenter plays while the dashboard of a real gateway is open.
//
// Every visitor has an address of a documentation range (RFC 5737). They are the ones the geo
// fixture of the gateway knows, and they belong to nobody. All of them come from this machine: the
// sender names the address in X-Forwarded-For, and demo/Caddyfile trusts loopback as a proxy.
//
// What a scene claims about the gateway is checked by `mise run demo --play all`.
package demo

import (
	"encoding/json"
	"fmt"
	"html"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Website is one made-up website behind the gateway.
type Website struct {
	Name    string // host name in demo/Caddyfile, and the name in the dashboard
	Alias   string // host name that a browser on this machine finds without DNS
	Listen  string // address of its backend
	Handler http.Handler
}

// The names end in .example, which nobody can register (RFC 2606).
const (
	Shop      = "hofladen-lindental.example"
	Pool      = "stadtbad-auenried.example"
	Club      = "verein-kranichfeld.example"
	Timetable = "api.fahrplan-nordtal.example"
)

// The only login of the shop that works.
const (
	customerName     = "demo"
	customerPassword = "demo"
)

func Websites() []Website {
	return []Website{
		{Shop, "hofladen.localhost", "127.0.0.1:8481", shop()},
		{Pool, "stadtbad.localhost", "127.0.0.1:8482", pool()},
		{Club, "verein.localhost", "127.0.0.1:8483", club()},
		{Timetable, "fahrplan.localhost", "127.0.0.1:8484", timetable()},
	}
}

const products = 60

func shop() http.Handler {
	links := []string{"/", "/produkte/1", "/produkte/2", "/produkte/3", "/suche?q=honig", "/login"}
	mux := http.NewServeMux()
	mux.Handle("GET /{$}", page("Hofladen Lindental", links, "Gemüse, Honig und Käse aus dem Lindental. Abholung freitags und samstags."))
	mux.HandleFunc("GET /produkte/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil || id < 1 || id > products {
			http.NotFound(w, r)
			return
		}
		pause(r, 20*time.Millisecond, 80*time.Millisecond)
		// The odd broken page belongs to a believable shop.
		if rand.N(100) == 0 { //nolint:gosec // chance, no secret
			http.Error(w, "Datenbank nicht erreichbar", http.StatusInternalServerError)
			return
		}
		writePage(w, fmt.Sprintf("Produkt %d", id), links, "Frisch vom Hof, solange der Vorrat reicht.")
	})
	mux.HandleFunc("GET /suche", func(w http.ResponseWriter, r *http.Request) {
		pause(r, 200*time.Millisecond, 1500*time.Millisecond)
		writePage(w, "Suche: "+r.URL.Query().Get("q"), links, "3 Treffer")
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		writeLogin(w, http.StatusOK, "")
	})
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		pause(r, 40*time.Millisecond, 120*time.Millisecond)
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		if r.PostFormValue("username") == customerName && r.PostFormValue("password") == customerPassword {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		writeLogin(w, http.StatusUnauthorized, "Name oder Passwort stimmt nicht.")
	})
	return withAssets(mux)
}

func pool() http.Handler {
	links := []string{"/", "/kurse", "/preise", "/oeffnungszeiten", "/kurse/export.csv"}
	mux := http.NewServeMux()
	mux.Handle("GET /{$}", page("Stadtbad Auenried", links, "Hallenbad und Sauna, heute bis 21 Uhr geöffnet."))
	mux.Handle("GET /kurse", page("Kurse", links, "Seepferdchen, Aquafitness und Rückenschwimmen."))
	mux.Handle("GET /preise", page("Preise", links, "Erwachsene 6 Euro, Kinder 3 Euro."))
	mux.Handle("GET /oeffnungszeiten", page("Öffnungszeiten", links, "Dienstag bis Sonntag, 8 bis 21 Uhr."))
	mux.HandleFunc("GET /kurse/export.csv", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		for i := range 40_000 { // about 2 MB
			if _, err := fmt.Fprintf(w, "%d;Aquafitness;Becken 2;2027-01-%02d;18:30;12 Plätze\n", i, i%28+1); err != nil {
				return
			}
		}
	})
	return withAssets(mux)
}

func club() http.Handler {
	links := []string{"/", "/blog/1", "/blog/2", "/blog/3", "/termine", "/kontakt"}
	mux := http.NewServeMux()
	mux.Handle("GET /{$}", page("Verein Kranichfeld", links, "Wir pflegen Wiesen und Nistplätze."))
	mux.HandleFunc("GET /blog/{id}", func(w http.ResponseWriter, r *http.Request) {
		pause(r, 30*time.Millisecond, 150*time.Millisecond)
		writePage(w, "Beitrag "+r.PathValue("id"), links, "Die ersten Kraniche sind zurück.")
	})
	mux.Handle("GET /termine", page("Termine", links, "Arbeitseinsatz am Samstag um 9 Uhr."))
	mux.Handle("GET /kontakt", page("Kontakt", links, "Schreib uns."))
	mux.Handle("POST /kontakt", page("Danke", links, "Deine Nachricht ist angekommen."))
	return withAssets(mux)
}

func timetable() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/haltestellen", func(w http.ResponseWriter, r *http.Request) {
		pause(r, 10*time.Millisecond, 40*time.Millisecond)
		writeJSON(w, []string{"Markt", "Bahnhof", "Schule", "Waldrand"})
	})
	mux.HandleFunc("GET /v1/abfahrten", func(w http.ResponseWriter, r *http.Request) {
		pause(r, 20*time.Millisecond, 120*time.Millisecond)
		writeJSON(w, map[string]any{"linie": 12, "ziel": "Bahnhof", "in_minuten": rand.N(20)}) //nolint:gosec // chance, no secret
	})
	// The slow scene asks this one.
	mux.HandleFunc("GET /v1/stoerungen", func(w http.ResponseWriter, r *http.Request) {
		pause(r, 2*time.Second, 4*time.Second)
		writeJSON(w, []string{})
	})
	return mux
}

// pause answers like an application that has work to do, and ends early when the client has gone.
func pause(r *http.Request, shortest, longest time.Duration) {
	select {
	case <-time.After(shortest + rand.N(longest-shortest)): //nolint:gosec // chance, no secret
	case <-r.Context().Done():
	}
}

func page(title string, links []string, text string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writePage(w, title, links, text) })
}

func writePage(w http.ResponseWriter, title string, links []string, text string) {
	var nav strings.Builder
	for _, link := range links {
		name := strings.Trim(link, "/")
		if name == "" {
			name = "Start"
		}
		fmt.Fprintf(&nav, `<a href="%s">%s</a> `, html.EscapeString(link), html.EscapeString(name))
	}
	writeHTML(w, http.StatusOK, title, "<nav>"+nav.String()+"</nav><p>"+html.EscapeString(text)+"</p>")
}

func writeLogin(w http.ResponseWriter, status int, message string) {
	writeHTML(w, status, "Anmelden", "<p>"+html.EscapeString(message)+`</p><form method="post" action="/login">
<input name="username" placeholder="Name"> <input name="password" type="password" placeholder="Passwort"> <button>Anmelden</button></form>`)
}

func writeHTML(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><html lang="de"><meta charset="utf-8"><title>%[1]s</title><link rel="stylesheet" href="/assets/style.css">
<h1>%[1]s</h1>%[2]s<footer>Erfundene Website der Schild-Demo.</footer></html>`, html.EscapeString(title), body)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func withAssets(mux *http.ServeMux) http.Handler {
	mux.HandleFunc("GET /assets/style.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		fmt.Fprint(w, "body{font:18px/1.6 system-ui;max-width:42rem;margin:3rem auto;padding:0 1rem}nav a{margin-right:1rem}footer{margin-top:3rem;color:#666;font-size:14px}")
	})
	mux.HandleFunc("GET /assets/logo.svg", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		fmt.Fprint(w, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><circle cx="5" cy="5" r="4" fill="#2a7"/></svg>`)
	})
	return mux
}
