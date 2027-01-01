package db

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"

	"nudgebee/forager/pkg/proxy"
	"nudgebee/forager/pkg/proxy/netguard"
)

// maxReplyRead is how much MySQL, SQL Server and ClickHouse may send for one query.
// The MySQL and SQL Server drivers hold a whole row in memory, and one value can be
// 2 GB. ClickHouse sends rows in blocks of up to 65,000, whatever max_rows says, and
// its driver holds a whole block. It is more than MaxResultBytes, because ClickHouse's
// rows after max_rows count too, and SQL Server sends two bytes for most characters.
const maxReplyRead = 2 * proxy.MaxResultBytes

// cappedDialer gives each connection the limit maxReplyRead.
type cappedDialer struct {
	*net.Dialer
	onLimit func()
}

func (d cappedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		return &proxy.CappedConn{TCPConn: tcp, Limit: maxReplyRead, OnLimit: d.onLimit}, nil
	}
	return conn, nil
}

// openPool opens the pool with a dialer that refuses cloud metadata addresses,
// on every connection the pool ever makes. onLimit is called when a connection
// stops reading at maxReplyRead.
func openPool(ctx context.Context, dbType, dsn, host string, onLimit func()) (*sql.DB, error) {
	dialer := netguard.NewDialer()
	capped := cappedDialer{dialer, onLimit}

	switch dbType {
	case "postgresql":
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			return nil, err
		}
		cfg.DialFunc = dialer.DialContext
		// The driver makes room for a whole row before it reads it, and one value
		// can be 1 GB.
		cfg.BuildFrontend = func(r io.Reader, w io.Writer) *pgproto3.Frontend {
			frontend := pgproto3.NewFrontend(r, w)
			frontend.SetMaxBodyLen(proxy.MaxResultBytes)
			return frontend
		}
		return stdlib.OpenDB(*cfg), nil

	case "mysql":
		cfg, err := mysql.ParseDSN(dsn)
		if err != nil {
			return nil, err
		}
		cfg.DialFunc = capped.DialContext
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			return nil, err
		}
		return sql.OpenDB(connector), nil

	case "mssql":
		connector, err := mssql.NewConnector(dsn)
		if err != nil {
			return nil, err
		}
		connector.Dialer = capped
		// The driver makes room for a whole value before it reads it. The server cuts
		// a longer value to this size. That is never returned: it is still over
		// MaxResultBytes as text, even at two bytes a character.
		connector.SessionInitSQL = fmt.Sprintf("SET TEXTSIZE %d", maxReplyRead)
		return sql.OpenDB(connector), nil

	case "clickhouse":
		opts, err := clickhouse.ParseDSN(dsn)
		if err != nil {
			return nil, err
		}
		opts.DialContext = func(ctx context.Context, addr string) (net.Conn, error) {
			conn, err := capped.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			if opts.TLS == nil {
				return conn, nil
			}
			// The driver leaves TLS to a custom dialer, so without this the password
			// would be sent in the clear.
			tlsConfig := opts.TLS.Clone()
			if tlsConfig.ServerName == "" {
				tlsConfig.ServerName = host
			}
			tlsConn := tls.Client(conn, tlsConfig)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return tlsConn, nil
		}
		return sql.OpenDB(clickhouse.Connector(opts)), nil

	case "oracle":
		if err := checkOracleHost(ctx, host); err != nil {
			return nil, err
		}
		return openOracle(dsn, dialer)

	default:
		return nil, fmt.Errorf("unsupported database type: %s", dbType)
	}
}

// checkOracleHost refuses a host that names, or resolves to, a cloud metadata
// address. godror connects inside Oracle's C client, which has no dial hook, so
// the host can only be checked before it connects. A host that does not resolve
// is refused, because the client may read it as something other than a name.
func checkOracleHost(ctx context.Context, host string) error {
	// Oracle also takes "tcps://host" and a list of hosts.
	if _, rest, ok := strings.Cut(host, "://"); ok {
		host = rest
	}
	for _, h := range strings.FieldsFunc(host, func(r rune) bool { return r == ',' || r == ';' }) {
		h = strings.TrimSpace(h)
		if name, _, err := net.SplitHostPort(h); err == nil {
			h = name
		}
		h = strings.Trim(h, "[]")
		if err := netguard.RefuseMetadataHost(h); err != nil {
			return err
		}
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, h)
		if err != nil {
			return fmt.Errorf("resolving oracle host: %w", err)
		}
		for _, a := range addrs {
			if err := netguard.RefuseMetadataHost(a.IP.String()); err != nil {
				return err
			}
		}
	}
	return nil
}
