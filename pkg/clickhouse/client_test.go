package clickhouse

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	chdriver "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/chcol"
	"github.com/altinity/altinity-mcp/internal/testutil/embeddedch"
	"github.com/altinity/altinity-mcp/pkg/config"
	"github.com/stretchr/testify/require"
)

func TestConfigureDialOverride(t *testing.T) {
	t.Parallel()

	t.Run("unset_preserves_default_dialing_and_formats_ipv6", func(t *testing.T) {
		t.Parallel()
		opts := &chdriver.Options{DialTimeout: time.Second}
		tlsConfig := &tls.Config{}
		configureDialOverride(opts, config.ClickHouseConfig{Host: "2001:db8::10", Port: 8443}, chdriver.HTTP, tlsConfig)
		require.Equal(t, []string{"[2001:db8::10]:8443"}, opts.Addr)
		require.Nil(t, opts.DialContext)
		require.Empty(t, tlsConfig.ServerName)
	})

	t.Run("bracketed_logical_ipv6_is_normalized", func(t *testing.T) {
		t.Parallel()
		opts := &chdriver.Options{DialTimeout: time.Second}
		unsetTLSConfig := &tls.Config{}
		configureDialOverride(opts, config.ClickHouseConfig{Host: "[2001:db8::10]", Port: 8443}, chdriver.Native, unsetTLSConfig)
		require.Equal(t, []string{"[2001:db8::10]:8443"}, opts.Addr)
		require.Nil(t, opts.DialContext)
		require.Empty(t, unsetTLSConfig.ServerName)

		tlsConfig := &tls.Config{}
		configureDialOverride(opts, config.ClickHouseConfig{
			Host: "[2001:db8::10]", ConnectHost: "10.0.0.25", Port: 8443,
		}, chdriver.Native, tlsConfig)
		require.Equal(t, []string{"[2001:db8::10]:8443"}, opts.Addr)
		require.NotNil(t, opts.DialContext)
		require.Equal(t, "2001:db8::10", tlsConfig.ServerName)
	})

	t.Run("non_clickhouse_destination_is_not_redirected", func(t *testing.T) {
		t.Parallel()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()

		accepted := make(chan struct{})
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr == nil {
				close(accepted)
				_ = conn.Close()
			}
		}()

		opts := &chdriver.Options{DialTimeout: time.Second}
		configureDialOverride(opts, config.ClickHouseConfig{
			Host: "logical.example", ConnectHost: "192.0.2.10", Port: 8443,
		}, chdriver.HTTP, nil)
		conn, err := opts.DialContext(context.Background(), listener.Addr().String())
		require.NoError(t, err)
		require.NoError(t, conn.Close())
		select {
		case <-accepted:
		case <-time.After(time.Second):
			t.Fatal("unrelated destination was not dialed")
		}
	})

	t.Run("connect_host_equal_to_logical_host", func(t *testing.T) {
		t.Parallel()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()
		host, portString, err := net.SplitHostPort(listener.Addr().String())
		require.NoError(t, err)
		port, err := strconv.Atoi(portString)
		require.NoError(t, err)

		opts := &chdriver.Options{DialTimeout: time.Second}
		configureDialOverride(opts, config.ClickHouseConfig{Host: host, ConnectHost: host, Port: port}, chdriver.HTTP, nil)
		conn, err := opts.DialContext(context.Background(), opts.Addr[0])
		require.NoError(t, err)
		require.NoError(t, conn.Close())
	})

	t.Run("ipv6_connect_host_is_joined_and_dialed", func(t *testing.T) {
		t.Parallel()
		listener, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback is unavailable: %v", err)
		}
		defer listener.Close()
		_, portString, err := net.SplitHostPort(listener.Addr().String())
		require.NoError(t, err)
		port, err := strconv.Atoi(portString)
		require.NoError(t, err)

		opts := &chdriver.Options{DialTimeout: time.Second}
		configureDialOverride(opts, config.ClickHouseConfig{
			Host: "logical.invalid", ConnectHost: "::1", Port: port,
		}, chdriver.HTTP, nil)
		conn, err := opts.DialContext(context.Background(), opts.Addr[0])
		require.NoError(t, err)
		require.Equal(t, "[::1]:"+portString, conn.RemoteAddr().String())
		require.NoError(t, conn.Close())
	})
}

func TestConnectHostDisablesEnvironmentProxyAndComposesRoles(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")

	for _, useTLS := range []bool{false, true} {
		useTLS := useTLS
		name := "http_proxy"
		if useTLS {
			name = "https_proxy"
		}
		t.Run(name, func(t *testing.T) {
			observed := make(chan *http.Request, 1)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				observed <- r.Clone(r.Context())
				w.WriteHeader(http.StatusOK)
			}))
			if useTLS {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()

			connectHost, portString, err := net.SplitHostPort(server.Listener.Addr().String())
			require.NoError(t, err)
			port, err := strconv.Atoi(portString)
			require.NoError(t, err)
			logicalHost := "logical.invalid"
			var tlsConfig *tls.Config
			if useTLS {
				require.NotEmpty(t, server.Certificate().DNSNames)
				logicalHost = server.Certificate().DNSNames[0]
				roots := x509.NewCertPool()
				roots.AddCert(server.Certificate())
				tlsConfig = &tls.Config{RootCAs: roots}
			}

			cfg := config.ClickHouseConfig{
				Host: logicalHost, ConnectHost: connectHost, Port: port,
				Protocol: config.HTTPProtocol, Roles: []string{"analyst"},
			}
			opts := &chdriver.Options{DialTimeout: time.Second}
			configureDialOverride(opts, cfg, chdriver.HTTP, tlsConfig)
			configureHTTPTransport(opts, cfg, chdriver.HTTP)
			require.NotNil(t, opts.TransportFunc)

			baseTransport := &http.Transport{
				Proxy:           http.ProxyFromEnvironment,
				TLSClientConfig: tlsConfig,
				DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
					return opts.DialContext(ctx, addr)
				},
			}
			roundTripper, err := opts.TransportFunc(baseTransport)
			require.NoError(t, err)
			require.Nil(t, baseTransport.Proxy, "connect_host must take precedence over environment proxies")
			require.IsType(t, &roleRoundTripper{}, roundTripper)

			scheme := "http"
			if useTLS {
				scheme = "https"
			}
			client := &http.Client{Transport: roundTripper, Timeout: 2 * time.Second}
			resp, err := client.Get(scheme + "://" + opts.Addr[0] + "/")
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			got := <-observed
			require.Equal(t, logicalHost+":"+portString, got.Host)
			require.Equal(t, "analyst", got.URL.Query().Get("role"))
		})
	}

	t.Run("unset_preserves_proxy_selection", func(t *testing.T) {
		cfg := config.ClickHouseConfig{Roles: []string{"analyst"}}
		opts := &chdriver.Options{}
		configureHTTPTransport(opts, cfg, chdriver.HTTP)
		require.NotNil(t, opts.TransportFunc)
		baseTransport := &http.Transport{Proxy: http.ProxyFromEnvironment}
		_, err := opts.TransportFunc(baseTransport)
		require.NoError(t, err)
		require.NotNil(t, baseTransport.Proxy)
	})
}

func TestConnectHostHTTPPreservesLogicalHostAndTLSIdentity(t *testing.T) {
	type observedRequest struct {
		host       string
		serverName string
	}
	observed := make(chan observedRequest, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed <- observedRequest{host: r.Host, serverName: r.TLS.ServerName}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	host, portString, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portString)
	require.NoError(t, err)
	require.NotEmpty(t, server.Certificate().DNSNames)
	logicalHost := server.Certificate().DNSNames[0]

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	tlsConfig := &tls.Config{RootCAs: roots}
	opts := &chdriver.Options{DialTimeout: time.Second}
	configureDialOverride(opts, config.ClickHouseConfig{
		Host: logicalHost, ConnectHost: host, Port: port,
	}, chdriver.HTTP, tlsConfig)

	transport := &http.Transport{
		TLSClientConfig: tlsConfig,
		DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			return opts.DialContext(ctx, addr)
		},
	}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	resp, err := client.Get("https://" + opts.Addr[0] + "/")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	got := <-observed
	require.Equal(t, logicalHost+":"+portString, got.host)
	require.Equal(t, logicalHost, got.serverName)
	require.Equal(t, logicalHost, tlsConfig.ServerName)
}

func TestConnectHostNativeTLSUsesLogicalCertificateName(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	host, portString, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portString)
	require.NoError(t, err)
	require.NotEmpty(t, server.Certificate().DNSNames)
	logicalHost := server.Certificate().DNSNames[0]
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	t.Run("logical_name_succeeds", func(t *testing.T) {
		opts := &chdriver.Options{DialTimeout: time.Second}
		configureDialOverride(opts, config.ClickHouseConfig{
			Host: logicalHost, ConnectHost: host, Port: port,
		}, chdriver.Native, &tls.Config{RootCAs: roots})
		conn, err := opts.DialContext(context.Background(), opts.Addr[0])
		require.NoError(t, err)
		require.NoError(t, conn.Close())
	})

	t.Run("connect_host_identity_is_rejected", func(t *testing.T) {
		opts := &chdriver.Options{DialTimeout: time.Second}
		configureDialOverride(opts, config.ClickHouseConfig{
			Host: "wrong.example", ConnectHost: host, Port: port,
		}, chdriver.Native, &tls.Config{RootCAs: roots})
		conn, err := opts.DialContext(context.Background(), opts.Addr[0])
		require.Error(t, err)
		require.Nil(t, conn)
		require.Contains(t, err.Error(), "wrong.example")
	})
}

func TestConnectHostPlainProtocols(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")

	for _, protocol := range []config.ClickHouseProtocol{config.HTTPProtocol, config.TCPProtocol} {
		protocol := protocol
		t.Run(string(protocol), func(t *testing.T) {
			options := []embeddedch.Option{}
			if protocol == config.TCPProtocol {
				options = append(options, embeddedch.WithTCPProtocol())
			}
			cfg := embeddedch.Setup(t, options...)
			cfg.ConnectHost = cfg.Host
			cfg.Host = "logical.invalid"
			client, err := NewClient(context.Background(), *cfg)
			require.NoError(t, err)
			require.NoError(t, client.Close())
		})
	}
}

// setupEmbeddedClickHouse boots a ClickHouse server as a host subprocess via
// embedded-clickhouse and returns a TCP-protocol config. This replaces the
// previous testcontainers-based fixture.
func setupEmbeddedClickHouse(t *testing.T) *config.ClickHouseConfig {
	t.Helper()
	return embeddedch.Setup(t, embeddedch.WithTCPProtocol())
}

// TestNewClient tests client creation
func TestNewClient(t *testing.T) {
	t.Parallel()
	t.Run("invalid_connect_host", func(t *testing.T) {
		t.Parallel()
		client, err := NewClient(context.Background(), config.ClickHouseConfig{ConnectHost: "https://10.0.0.25"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "clickhouse.connect_host")
		require.Nil(t, client)
	})

	t.Run("invalid_config", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		cfg := config.ClickHouseConfig{
			Host:     "invalid-host-that-does-not-exist",
			Port:     9999,
			Database: "default",
			Username: "default",
			Protocol: config.TCPProtocol,
		}

		client, err := NewClient(ctx, cfg)
		require.Error(t, err)
		require.Nil(t, client)
		require.Contains(t, err.Error(), "failed to connect to ClickHouse")
	})

	t.Run("valid_config_but_no_server", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		cfg := config.ClickHouseConfig{
			Host:     "localhost",
			Port:     19999, // Use a port that's unlikely to be in use
			Database: "default",
			Username: "default",
			Protocol: config.TCPProtocol,
		}

		client, err := NewClient(ctx, cfg)
		require.Error(t, err)
		require.Nil(t, client)
	})
}

// TestClientOperations tests client operations with real ClickHouse
func TestClientOperations(t *testing.T) {
	t.Parallel()
	cfg := setupEmbeddedClickHouse(t)
	ctx := context.Background()

	client, err := NewClient(ctx, *cfg)
	require.NoError(t, err)
	require.NotNil(t, client)
	defer func() { require.NoError(t, client.Close()) }()

	t.Run("ping", func(t *testing.T) {
		err := client.Ping(ctx)
		require.NoError(t, err)
	})

	t.Run("list_tables", func(t *testing.T) {
		tables, err := client.ListTables(ctx, "default")
		require.NoError(t, err)
		require.NotNil(t, tables)
	})

	t.Run("execute_ddl", func(t *testing.T) {
		result, err := client.ExecuteQuery(ctx, "CREATE TABLE test_table (id UInt64, name String) ENGINE = Memory")
		require.NoError(t, err)
		require.NotNil(t, result)
		require.Empty(t, result.Error)
	})

	t.Run("execute_insert", func(t *testing.T) {
		result, err := client.ExecuteQuery(ctx, "INSERT INTO test_table VALUES (1, 'test')")
		require.NoError(t, err)
		require.NotNil(t, result)
		require.Empty(t, result.Error)
	})

	t.Run("execute_select", func(t *testing.T) {
		result, err := client.ExecuteQuery(ctx, "SELECT * FROM test_table")
		require.NoError(t, err)
		require.NotNil(t, result)
		require.Empty(t, result.Error)
		require.NotEmpty(t, result.Columns)
		require.NotEmpty(t, result.Rows)
	})

	t.Run("describe_table", func(t *testing.T) {
		columns, err := client.DescribeTable(ctx, "default", "test_table")
		require.NoError(t, err)
		require.NotEmpty(t, columns)
		require.Equal(t, "id", columns[0].Name)
		require.Equal(t, "name", columns[1].Name)
	})
}

func TestClientErrorPaths(t *testing.T) {
	t.Parallel()
	t.Run("ping_failure", func(t *testing.T) {
		t.Parallel()
		cfg := &config.ClickHouseConfig{Host: "127.0.0.1", Port: 65000, Database: "default", Username: "default", Protocol: config.TCPProtocol}
		ctx := context.Background()
		client, err := NewClient(ctx, *cfg)
		require.Error(t, err)
		require.Nil(t, client)
	})

	t.Run("describe_table_not_exists", func(t *testing.T) {
		t.Parallel()
		cfg := setupEmbeddedClickHouse(t)
		ctx := context.Background()
		client, err := NewClient(ctx, *cfg)
		require.NoError(t, err)
		defer func() { _ = client.Close() }()
		_, err = client.DescribeTable(ctx, cfg.Database, "not_exists")
		require.Error(t, err)
		require.Contains(t, err.Error(), "columns not found")
	})

	t.Run("non_select_error", func(t *testing.T) {
		t.Parallel()
		cfg := setupEmbeddedClickHouse(t)
		ctx := context.Background()
		client, err := NewClient(ctx, *cfg)
		require.NoError(t, err)
		defer func() { _ = client.Close() }()
		_, err = client.ExecuteQuery(ctx, "CREATE TABLE broken ENGINE = Memory")
		require.Error(t, err)
	})

	t.Run("read_only_blocks_non_select", func(t *testing.T) {
		t.Parallel()
		client := &Client{
			config: config.ClickHouseConfig{
				ReadOnly: true,
			},
		}
		_, err := client.ExecuteQuery(context.Background(), "INSERT INTO t VALUES (1)")
		require.Error(t, err)
		require.Contains(t, err.Error(), "read-only mode allows only")
	})
}

// TestUtilityFunctions tests utility functions
func TestUtilityFunctions(t *testing.T) {
	t.Parallel()
	t.Run("IsSelectQuery", func(t *testing.T) {
		t.Parallel()
		require.True(t, IsSelectQuery("SELECT * FROM table"))
		require.True(t, IsSelectQuery("  select * from table  "))
		require.True(t, IsSelectQuery("WITH cte AS (SELECT 1) SELECT * FROM cte"))
		require.False(t, IsSelectQuery("INSERT INTO table VALUES (1)"))
		require.False(t, IsSelectQuery("CREATE TABLE test (id INT)"))
		// Test with -- comments
		require.True(t, IsSelectQuery("-- comment\nSELECT * FROM table"))
		require.False(t, IsSelectQuery("-- comment\nINSERT INTO table VALUES (1)"))
		require.True(t, IsSelectQuery("SELECT * FROM table -- comment"))
		require.True(t, IsSelectQuery("-- comment\nWITH cte AS (SELECT 1) SELECT * FROM cte"))
		// Test with /* */ comments
		require.True(t, IsSelectQuery("/* comment */ SELECT * FROM table"))
		require.False(t, IsSelectQuery("/* comment */ INSERT INTO table VALUES (1)"))
		require.True(t, IsSelectQuery("SELECT /* comment */ * FROM table"))
		require.True(t, IsSelectQuery("/* multiline\ncomment */ SELECT * FROM table"))
		require.False(t, IsSelectQuery("/* comment */ CREATE TABLE test (id INT)"))
		// Test with both comment types
		require.True(t, IsSelectQuery("-- line comment\n/* block comment */ SELECT * FROM table"))
		require.False(t, IsSelectQuery("-- line comment\n/* block comment */ INSERT INTO table VALUES (1)"))
		// Mid-query single-line comments (multiline input)
		require.True(t, IsSelectQuery("SELECT 1\n-- mid comment\nFROM table"))
		require.False(t, IsSelectQuery("-- first line\n-- second line\nINSERT INTO table VALUES (1)"))
		require.True(t, IsSelectQuery("\n-- leading blank\n\nSELECT 1"))
		// Additional query types
		require.True(t, IsSelectQuery("DESC table"))
		require.True(t, IsSelectQuery("EXISTS (SELECT 1)"))
		require.True(t, IsSelectQuery("EXPLAIN SELECT * FROM table"))
	})

	t.Run("truncateString", func(t *testing.T) {
		t.Parallel()
		require.Equal(t, "hello", truncateString("hello", 10))
		require.Equal(t, "hello...", truncateString("hello world", 5))
	})

	t.Run("convertToSerializable", func(t *testing.T) {
		t.Parallel()
		now := time.Now()
		require.Equal(t, now.Format(time.RFC3339), convertToSerializable(now))
		require.Equal(t, "hello", convertToSerializable([]byte("hello")))
		require.Equal(t, 123, convertToSerializable(123))
	})
}

func TestConvertToSerializableNonFiniteFloats(t *testing.T) {
	t.Parallel()

	fFinite := 1.5
	fNaN := math.NaN()
	fPosInf := math.Inf(1)
	fNegInf := math.Inf(-1)

	variantNaN := chcol.NewVariant(math.NaN())
	variantFinite := chcol.NewVariant(1.5)
	var nilVariant *chcol.Variant

	jsonWithNonFinite := chcol.NewJSON()
	jsonWithNonFinite.SetValueAtPath("a", 1.5)
	jsonWithNonFinite.SetValueAtPath("b", math.NaN())
	jsonWithNonFinite.SetValueAtPath("nested.inf", math.Inf(-1))

	jsonFinite := chcol.NewJSON()
	jsonFinite.SetValueAtPath("a", 1.5)
	var nilJSON *chcol.JSON

	tests := []struct {
		name     string
		input    interface{}
		wantJSON string
	}{
		{name: "float64_nan", input: math.NaN(), wantJSON: `null`},
		{name: "float64_pos_inf", input: math.Inf(1), wantJSON: `null`},
		{name: "float64_neg_inf", input: math.Inf(-1), wantJSON: `null`},
		{name: "float32_nan", input: float32(math.NaN()), wantJSON: `null`},
		{name: "float32_pos_inf", input: float32(math.Inf(1)), wantJSON: `null`},
		{name: "float32_neg_inf", input: float32(math.Inf(-1)), wantJSON: `null`},
		{name: "ptr_float64_nan", input: &fNaN, wantJSON: `null`},
		{name: "ptr_float64_pos_inf", input: &fPosInf, wantJSON: `null`},
		{name: "ptr_float64_neg_inf", input: &fNegInf, wantJSON: `null`},
		{name: "ptr_float64_finite", input: &fFinite, wantJSON: `1.5`},
		{name: "slice_float64", input: []float64{1.5, math.NaN(), math.Inf(1), math.Inf(-1)}, wantJSON: `[1.5,null,null,null]`},
		{name: "slice_ptr_float64", input: []*float64{&fFinite, &fNaN, nil}, wantJSON: `[1.5,null,null]`},
		{name: "nested_slice_float32", input: [][]float32{{1.5, float32(math.NaN())}, {float32(math.Inf(-1))}}, wantJSON: `[[1.5,null],[null]]`},
		{name: "array_float64", input: [2]float64{math.NaN(), 2.5}, wantJSON: `[null,2.5]`},
		{name: "map_float64", input: map[string]float64{"a": 1.5, "b": math.NaN(), "c": math.Inf(1)}, wantJSON: `{"a":1.5,"b":null,"c":null}`},
		{name: "slice_map_any", input: []map[string]interface{}{{"a": 1, "b": math.NaN()}}, wantJSON: `[{"a":1,"b":null}]`},
		{name: "finite_float64", input: 1.5, wantJSON: `1.5`},
		{name: "finite_float32", input: float32(2.5), wantJSON: `2.5`},
		{name: "finite_slice_float64", input: []float64{1.5, 2.5}, wantJSON: `[1.5,2.5]`},
		{name: "bytes", input: []byte("hello"), wantJSON: `"hello"`},
		{name: "nil", input: nil, wantJSON: `null`},
		{name: "chcol_variant_nan", input: variantNaN, wantJSON: `null`},
		{name: "chcol_variant_ptr_nan", input: &variantNaN, wantJSON: `null`},
		{name: "chcol_variant_ptr_nil", input: nilVariant, wantJSON: `null`},
		{name: "chcol_variant_finite", input: variantFinite, wantJSON: `1.5`},
		{name: "chcol_dynamic_slice", input: []chcol.Dynamic{chcol.NewDynamic(1.5), chcol.NewDynamic(math.Inf(1))}, wantJSON: `[1.5,null]`},
		{name: "chcol_variant_map", input: map[string]chcol.Variant{"a": variantFinite, "b": variantNaN}, wantJSON: `{"a":1.5,"b":null}`},
		{name: "chcol_json_ptr_non_finite", input: jsonWithNonFinite, wantJSON: `{"a":1.5,"b":null,"nested":{"inf":null}}`},
		{name: "chcol_json_val_non_finite", input: *jsonWithNonFinite, wantJSON: `{"a":1.5,"b":null,"nested":{"inf":null}}`},
		{name: "chcol_json_ptr_nil", input: nilJSON, wantJSON: `null`},
		{name: "chcol_json_slice", input: []*chcol.JSON{jsonFinite, jsonWithNonFinite}, wantJSON: `[{"a":1.5},{"a":1.5,"b":null,"nested":{"inf":null}}]`},
		{name: "chcol_json_val_slice", input: []chcol.JSON{*jsonFinite, *jsonWithNonFinite}, wantJSON: `[{"a":1.5},{"a":1.5,"b":null,"nested":{"inf":null}}]`},
		{name: "chcol_json_val_slice_non_finite_first", input: []chcol.JSON{*jsonWithNonFinite, *jsonFinite}, wantJSON: `[{"a":1.5,"b":null,"nested":{"inf":null}},{"a":1.5}]`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := convertToSerializable(tc.input)
			raw, err := json.Marshal(got)
			require.NoError(t, err)
			require.JSONEq(t, tc.wantJSON, string(raw))
		})
	}

	t.Run("finite_containers_keep_original_type", func(t *testing.T) {
		t.Parallel()
		s := []float64{1.5, 2.5}
		gotSlice := convertToSerializable(s)
		_, ok := gotSlice.([]float64)
		require.True(t, ok, "finite []float64 should be returned unchanged")

		m := map[string]float64{"a": 1.5}
		gotMap := convertToSerializable(m)
		_, ok = gotMap.(map[string]float64)
		require.True(t, ok, "finite map[string]float64 should be returned unchanged")
	})
}

// TestTLSConfig tests TLS configuration building
func TestTLSConfig(t *testing.T) {
	t.Parallel()
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		cfg := &config.TLSConfig{Enabled: false}
		tlsConfig, err := buildTLSConfig(cfg)
		require.NoError(t, err)
		require.Nil(t, tlsConfig)
	})

	t.Run("enabled_insecure", func(t *testing.T) {
		t.Parallel()
		cfg := &config.TLSConfig{
			Enabled:            true,
			InsecureSkipVerify: true,
		}
		tlsConfig, err := buildTLSConfig(cfg)
		require.NoError(t, err)
		require.NotNil(t, tlsConfig)
		require.True(t, tlsConfig.InsecureSkipVerify)
	})

	t.Run("ca_cert_not_found", func(t *testing.T) {
		t.Parallel()
		cfg := &config.TLSConfig{
			Enabled: true,
			CaCert:  "/path/that/does/not/exist/ca.crt",
		}
		tlsConfig, err := buildTLSConfig(cfg)
		require.Error(t, err)
		require.Nil(t, tlsConfig)
		require.Contains(t, err.Error(), "failed to read CA certificate")
	})

	t.Run("client_cert_not_found", func(t *testing.T) {
		t.Parallel()
		cfg := &config.TLSConfig{
			Enabled:    true,
			ClientCert: "/path/that/does/not/exist/client.crt",
			ClientKey:  "/path/that/does/not/exist/client.key",
		}
		tlsConfig, err := buildTLSConfig(cfg)
		require.Error(t, err)
		require.Nil(t, tlsConfig)
		require.Contains(t, err.Error(), "failed to load client key pair")
	})
}

func TestPrepareHTTPAuthForClickHouse(t *testing.T) {
	t.Parallel()
	t.Run("http_tls_bearer_uses_jwt_hook", func(t *testing.T) {
		t.Parallel()
		cfg := config.ClickHouseConfig{
			Protocol: config.HTTPProtocol,
			TLS: config.TLSConfig{
				Enabled: true,
			},
			HttpHeaders: map[string]string{
				"Authorization": "Bearer secret-token",
				"X-Test":        "value",
			},
		}

		headers, getJWT := prepareHTTPAuthForClickHouse(cfg)
		require.NotNil(t, getJWT)
		require.Equal(t, "value", headers["X-Test"])
		_, hasAuth := headers["Authorization"]
		require.False(t, hasAuth)

		token, err := getJWT(context.Background())
		require.NoError(t, err)
		require.Equal(t, "secret-token", token)
	})

	t.Run("non_tls_keeps_authorization_header", func(t *testing.T) {
		t.Parallel()
		cfg := config.ClickHouseConfig{
			Protocol: config.HTTPProtocol,
			HttpHeaders: map[string]string{
				"Authorization": "Bearer secret-token",
			},
		}

		headers, getJWT := prepareHTTPAuthForClickHouse(cfg)
		require.Nil(t, getJWT)
		require.Equal(t, "Bearer secret-token", headers["Authorization"])
	})

	t.Run("custom_auth_scheme_kept_as_header", func(t *testing.T) {
		t.Parallel()
		cfg := config.ClickHouseConfig{
			Protocol: config.HTTPProtocol,
			TLS: config.TLSConfig{
				Enabled: true,
			},
			HttpHeaders: map[string]string{
				"Authorization": "Basic abc",
			},
		}

		headers, getJWT := prepareHTTPAuthForClickHouse(cfg)
		require.Nil(t, getJWT)
		require.Equal(t, "Basic abc", headers["Authorization"])
	})

	t.Run("no_headers_returns_nil", func(t *testing.T) {
		t.Parallel()
		cfg := config.ClickHouseConfig{
			Protocol: config.HTTPProtocol,
		}
		headers, getJWT := prepareHTTPAuthForClickHouse(cfg)
		require.Nil(t, headers)
		require.Nil(t, getJWT)
	})

	t.Run("tcp_protocol_keeps_all_headers", func(t *testing.T) {
		t.Parallel()
		cfg := config.ClickHouseConfig{
			Protocol: config.TCPProtocol,
			TLS: config.TLSConfig{
				Enabled: true,
			},
			HttpHeaders: map[string]string{
				"Authorization": "Bearer secret-token",
			},
		}
		headers, getJWT := prepareHTTPAuthForClickHouse(cfg)
		require.Nil(t, getJWT)
		require.Equal(t, "Bearer secret-token", headers["Authorization"])
	})

	t.Run("empty_bearer_token_kept_as_header", func(t *testing.T) {
		t.Parallel()
		cfg := config.ClickHouseConfig{
			Protocol: config.HTTPProtocol,
			TLS: config.TLSConfig{
				Enabled: true,
			},
			HttpHeaders: map[string]string{
				"Authorization": "Bearer ",
			},
		}
		headers, getJWT := prepareHTTPAuthForClickHouse(cfg)
		require.Nil(t, getJWT)
		require.Equal(t, "Bearer ", headers["Authorization"])
	})

	t.Run("no_authorization_header_with_tls", func(t *testing.T) {
		t.Parallel()
		cfg := config.ClickHouseConfig{
			Protocol: config.HTTPProtocol,
			TLS: config.TLSConfig{
				Enabled: true,
			},
			HttpHeaders: map[string]string{
				"X-Custom": "value",
			},
		}
		headers, getJWT := prepareHTTPAuthForClickHouse(cfg)
		require.Nil(t, getJWT)
		require.Equal(t, "value", headers["X-Custom"])
	})

	t.Run("case_insensitive_authorization", func(t *testing.T) {
		t.Parallel()
		cfg := config.ClickHouseConfig{
			Protocol: config.HTTPProtocol,
			TLS: config.TLSConfig{
				Enabled: true,
			},
			HttpHeaders: map[string]string{
				"authorization": "Bearer my-token",
			},
		}
		headers, getJWT := prepareHTTPAuthForClickHouse(cfg)
		require.NotNil(t, getJWT)
		_, hasAuth := headers["authorization"]
		require.False(t, hasAuth)
		token, err := getJWT(context.Background())
		require.NoError(t, err)
		require.Equal(t, "my-token", token)
	})
}

func TestNewClientConfigIsolation(t *testing.T) {
	t.Parallel()
	cfg := setupEmbeddedClickHouse(t)
	cfg.HttpHeaders = map[string]string{"X-Static": "1"}
	cfg.ExtraSettings = map[string]string{"max_threads": "1"}
	cfg.Roles = []string{"reader"}
	client, err := NewClient(context.Background(), *cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, client.Close()) }()

	cfg.HttpHeaders["X-Static"] = "caller-changed"
	cfg.ExtraSettings["max_threads"] = "2"
	cfg.Roles[0] = "caller-changed"
	require.Equal(t, map[string]string{"X-Static": "1"}, client.config.HttpHeaders)
	require.Equal(t, map[string]string{"max_threads": "1"}, client.config.ExtraSettings)
	require.Equal(t, []string{"reader"}, client.config.Roles)
	result, err := client.ExecuteQuery(context.Background(), "SELECT toUInt64(getSetting('max_threads')) AS threads")
	require.NoError(t, err)
	require.Empty(t, result.Error)
	require.Equal(t, [][]interface{}{{uint64(1)}}, result.Rows)
}
