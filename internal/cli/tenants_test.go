package cli

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
)

// fakePostgres runs serve on each connection after its startup message, and returns the database URL.
func fakePostgres(t *testing.T, serve func(*pgproto3.Backend)) string {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			backend := pgproto3.NewBackend(conn, conn)
			if _, startErr := backend.ReceiveStartupMessage(); startErr == nil {
				serve(backend)
			}
			_ = conn.Close()
		}
	}()
	return "postgres://bronze_migrator:synthetic@" + listener.Addr().String() + "/bronze_test?sslmode=disable"
}

func send(t *testing.T, backend *pgproto3.Backend, messages ...pgproto3.BackendMessage) {
	t.Helper()
	for _, message := range messages {
		backend.Send(message)
	}
	if err := backend.Flush(); err != nil {
		t.Errorf("fake PostgreSQL: %v", err)
	}
}

func TestTenantsCommandsMakeDatabaseErrorsSafe(t *testing.T) {
	t.Parallel()

	refusal := &pgproto3.ErrorResponse{Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: "57P03", Message: "synthetic \x1b[31mrefusal\r"}
	for name, serve := range map[string]func(*pgproto3.Backend){
		"connect migrator database": func(backend *pgproto3.Backend) { send(t, backend, refusal) },
		"verify migrator role": func(backend *pgproto3.Backend) {
			send(t, backend, &pgproto3.AuthenticationOk{}, &pgproto3.ReadyForQuery{TxStatus: 'I'})
			if _, err := backend.Receive(); err != nil { // the ping
				t.Errorf("fake PostgreSQL: %v", err)
			}
			send(t, backend, &pgproto3.EmptyQueryResponse{}, &pgproto3.ReadyForQuery{TxStatus: 'I'})
			if _, err := backend.Receive(); err != nil { // the role query
				t.Errorf("fake PostgreSQL: %v", err)
			}
			send(t, backend, refusal)
		},
	} {
		_, _, err := runBronze(t, map[string]string{"BRONZE_MIGRATOR_DATABASE_URL": fakePostgres(t, serve)}, "tenants", "create", "--slug", "acme", "--name", "Acme")
		wantInError(t, err, name, "synthetic \ufffd[31mrefusal\ufffd")
	}
}

// pgx puts each address that it tried on its own line.
func TestTenantsCommandsShowEveryDatabaseAddress(t *testing.T) {
	t.Parallel()

	const databaseURL = "postgres://bronze_migrator:synthetic@127.0.0.1:1,127.0.0.1:2/bronze_test?sslmode=disable"
	_, _, err := runBronze(t, map[string]string{"BRONZE_MIGRATOR_DATABASE_URL": databaseURL}, "tenants", "create", "--slug", "acme", "--name", "Acme")
	wantInError(t, err, "database=bronze_test`: 127.0.0.1:1 ", " 127.0.0.1:2 ")
	if err != nil && strings.ContainsAny(err.Error(), "\n\t\ufffd") {
		t.Errorf("error = %q, want one line without replaced characters", err)
	}
}

// Not parallel: signals reach the whole process.
func TestTenantsCommandsCancelOnSignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		databaseURL := fakePostgres(t, func(backend *pgproto3.Backend) {
			if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
				t.Errorf("send %v: %v", sig, err)
			}
			if _, err := backend.Receive(); err == nil { // fails when the command hangs up
				t.Errorf("%v: the command went on", sig)
			}
		})
		_, _, err := runBronze(t, map[string]string{"BRONZE_MIGRATOR_DATABASE_URL": databaseURL}, "tenants", "create", "--slug", "acme", "--name", "Acme")
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%v: error = %v, want context.Canceled", sig, err)
		}
	}
}
