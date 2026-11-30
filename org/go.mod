module github.com/nfltr/relay/org

go 1.27.2

require (
	github.com/coreos/go-oidc/v3 v3.21.0
	github.com/fsnotify/fsnotify v1.9.0
	github.com/nfltr/relay/client v0.29.4
	github.com/stripe/krl v0.0.0-20250403164848-fcf8101b2f53
	golang.org/x/crypto v0.58.0
	golang.org/x/sys v0.49.0
)

require (
	github.com/go-jose/go-jose/v4 v4.1.6 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/grpc-ecosystem/grpc-gateway/v2 v2.29.0 // indirect
	github.com/nfltr/link/pathswitch v0.1.7-0.20261130063808-8d992e59ef81 // indirect
	github.com/nfltr/relay/proto v0.23.2 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	google.golang.org/genproto/googleapis/api v0.0.0-20260803160001-6ac0973c030d // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260803160001-6ac0973c030d // indirect
	google.golang.org/grpc v1.83.2 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)

// Built against the agent wire before nfltr.relay.v1 (client generation 4);
// use v0.4.0 or later.
retract [v0.0.0, v0.3.1]
