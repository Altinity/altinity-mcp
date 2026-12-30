package server

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	chproto "github.com/ClickHouse/ch-go/proto"
	driver "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/column"
	"github.com/ClickHouse/clickhouse-go/v2/lib/proto"
	"github.com/altinity/altinity-mcp/pkg/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
)

func TestExecuteQueryNonFiniteFloats(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			http.Error(w, "bad query", http.StatusInternalServerError)
			return
		}
		block := proto.NewBlock()
		if strings.Contains(string(query), "displayName()") {
			for _, c := range []struct{ name, typ string }{
				{"displayName()", "String"},
				{"version()", "String"},
				{"revision()", "UInt32"},
				{"timezone()", "String"},
			} {
				if err := block.AddColumn(c.name, column.Type(c.typ)); err != nil {
					t.Error(err)
					return
				}
			}
			err = block.Append("fake", "25.1.1", uint32(driver.ClientTCPProtocolVersion), "UTC")
		} else if strings.Contains(string(query), "SELECT 1") {
			err = block.AddColumn("1", column.Type("UInt8"))
			if err == nil {
				err = block.Append(uint8(1))
			}
		} else {
			for _, c := range []struct{ name, typ string }{
				{"avg_val", "Float64"},
				{"inf_val", "Float64"},
				{"arr_val", "Array(Float64)"},
			} {
				if err := block.AddColumn(c.name, column.Type(c.typ)); err != nil {
					t.Error(err)
					return
				}
			}
			err = block.Append(math.NaN(), math.Inf(1), []float64{1.5, math.NaN()})
		}
		if err != nil {
			t.Error(err)
			http.Error(w, "encode query", http.StatusInternalServerError)
			return
		}
		buffer := new(chproto.Buffer)
		if err := block.Encode(buffer, uint64(driver.ClientTCPProtocolVersion)); err != nil {
			t.Error(err)
			return
		}
		_, _ = w.Write(buffer.Buf)
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	require.NoError(t, err)
	host, portText, err := net.SplitHostPort(u.Host)
	require.NoError(t, err)
	port, err := strconv.Atoi(portText)
	require.NoError(t, err)

	cfg := config.ClickHouseConfig{
		Host:     host,
		Port:     port,
		Protocol: config.HTTPProtocol,
		Username: "default",
		ReadOnly: true,
	}
	srv := NewClickHouseMCPServer(config.Config{ClickHouse: cfg}, "test")

	const wantJSON = `{"columns":["avg_val","inf_val","arr_val"],"types":["Float64","Float64","Array(Float64)"],"rows":[[null,null,[1.5,null]]],"count":1}`

	t.Run("mcp_execute_query", func(t *testing.T) {
		ctx := context.WithValue(context.Background(), CHJWEServerKey, srv)
		req := &mcp.CallToolRequest{
			Params: &mcp.CallToolParamsRaw{
				Name:      "execute_query",
				Arguments: json.RawMessage(`{"query":"SELECT avg(number), 1/0, [1.5, nan] FROM numbers(0)"}`),
			},
		}
		result, err := HandleExecuteQuery(ctx, req)
		require.NoError(t, err)
		require.NotNil(t, result)
		require.False(t, result.IsError)
		require.Len(t, result.Content, 1)
		textContent, ok := result.Content[0].(*mcp.TextContent)
		require.True(t, ok)
		require.JSONEq(t, wantJSON, textContent.Text)
	})

	t.Run("openapi_execute_query", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/openapi/execute_query?query=SELECT+avg(number)+FROM+numbers(0)", nil)
		req = req.WithContext(context.WithValue(req.Context(), CHJWEServerKey, srv))
		rr := httptest.NewRecorder()
		srv.OpenAPIHandler(rr, req)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.JSONEq(t, wantJSON, rr.Body.String())
	})
}
