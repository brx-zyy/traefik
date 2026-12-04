module github.com/brx-zyy/traefik-digest-dependency-repro

go 1.27.0

require github.com/abbot/go-http-auth v0.0.0-00010101000000-000000000000

replace github.com/abbot/go-http-auth => github.com/containous/go-http-auth v0.4.1-0.20260804094822-b975dcaa8c48
