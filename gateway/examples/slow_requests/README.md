# slow_requests: a Schild module of your own

An example of a module that lives outside of the Schild repository. It counts the requests that
take longer than a limit from the Caddyfile, and shows the number for each website at `/metrics`.
All of it is in [slow_requests.go](slow_requests.go).

Build it from the root of this repository, with the modules it needs:

```sh
schild=github.com/deutschland-schild/schild
GOWORK=off xcaddy build v2.11.9 \
  --with $schild/gateway/caddyplugin \
  --with $schild/gateway/feature/storage/caddymodule \
  --with $schild/gateway/feature/hot_path/caddymodule \
  --with $schild/gateway/feature/metrics/caddymodule \
  --with example.com/slow_requests=./gateway/examples/slow_requests \
  --replace $schild/gateway=./gateway \
  --replace $schild/contract=./contract
```

And set it in the Caddyfile:

```caddyfile
{
	schild {
		slow_requests {
			over 500ms
		}
	}
}
```

The folder is a Go module of its own and not in `go.work`. Its `go.mod` names only what the code
imports, so `go build` works here after `go mod tidy`. `gateway/caddyplugin/from_outside` builds it,
starts a gateway with it and checks the count.

The API of the public packages is unstable: it can change in any release. What a module can do is
in [ARCHITECTURE.md, section 4](../../ARCHITECTURE.md#4-what-a-module-can-do-beyond-build).
