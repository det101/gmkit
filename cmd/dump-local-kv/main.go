// Command dump-local-kv inspects a local_kv container file.
//
// By default it lists alias, length and last-updated time only; --show-key
// turns on base64 dumping for cases where the operator really needs the raw
// bytes (signing keys, audit, migration, etc.).
//
// Usage:
//
//	GO_GM_PASSPHRASE=... dump-local-kv --in ./local.gmkv
//	GO_GM_PASSPHRASE=... dump-local-kv --in ./local.gmkv --alias kms.local.defaultSm2PublicKey --show-key
//	GO_GM_PASSPHRASE=... dump-local-kv --in ./local.gmkv --format json
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/det101/gmkit/container"
)

const passphraseEnv = "GO_GM_PASSPHRASE"

type cliOptions struct {
	in         string
	passphrase string
	alias      string
	showKey    bool
	format     string
}

type entryView struct {
	Alias     string `json:"alias"`
	Length    int    `json:"length"`
	UpdatedAt string `json:"updatedAt,omitempty"`
	KeyBase64 string `json:"keyBase64,omitempty"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "dump-local-kv:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	opts, err := parseFlags(args, stderr)
	if err != nil {
		return err
	}
	if err := opts.validate(); err != nil {
		return err
	}

	c, err := container.NewLocalKVContainer(container.LocalKVConfig{
		Path:       opts.in,
		Passphrase: opts.passphrase,
	})
	if err != nil {
		return fmt.Errorf("open kv: %w", err)
	}

	ctx := context.Background()
	views, err := collectViews(ctx, c, opts)
	if err != nil {
		return err
	}
	return writeViews(stdout, opts.format, views, opts.showKey)
}

func collectViews(ctx context.Context, c *container.LocalKVContainer, opts *cliOptions) ([]entryView, error) {
	if opts.alias != "" {
		entry, err := c.Read(ctx, container.KeyQuery{Alias: opts.alias})
		if err != nil {
			return nil, err
		}
		return []entryView{toView(entry, time.Time{}, opts.showKey)}, nil
	}

	metas, err := c.List(ctx)
	if err != nil {
		return nil, err
	}
	views := make([]entryView, 0, len(metas))
	for _, m := range metas {
		entry, err := c.Read(ctx, container.KeyQuery{Alias: m.Alias})
		if err != nil {
			return nil, err
		}
		views = append(views, toView(entry, m.UpdatedAt, opts.showKey))
	}
	return views, nil
}

func toView(entry *container.KeyEntry, updatedAt time.Time, showKey bool) entryView {
	raw, _ := base64.StdEncoding.DecodeString(entry.KeyBase64)
	v := entryView{
		Alias:  entry.Alias,
		Length: len(raw),
	}
	if !updatedAt.IsZero() {
		v.UpdatedAt = updatedAt.Format(time.RFC3339Nano)
	}
	if showKey {
		v.KeyBase64 = entry.KeyBase64
	}
	return v
}

func writeViews(w io.Writer, format string, views []entryView, showKey bool) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(views)
	case "text", "":
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		header := "ALIAS\tBYTES\tUPDATED"
		if showKey {
			header += "\tBASE64"
		}
		fmt.Fprintln(tw, header)
		for _, v := range views {
			line := fmt.Sprintf("%s\t%d\t%s", v.Alias, v.Length, v.UpdatedAt)
			if showKey {
				line += "\t" + v.KeyBase64
			}
			fmt.Fprintln(tw, line)
		}
		return tw.Flush()
	default:
		return fmt.Errorf("unsupported format: %s (want text|json)", format)
	}
}

func parseFlags(args []string, stderr io.Writer) (*cliOptions, error) {
	fs := flag.NewFlagSet("dump-local-kv", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, `用法: dump-local-kv --in <file> [选项]

读取 local_kv 容器加密文件，默认只列别名/字节数/更新时间，不输出密钥体。

参数:
  --in           KV 文件路径（必填）
  --passphrase   解密口令；为空时回退到 %s 环境变量
  --alias        只读取该别名（不传则列出全部）
  --show-key     输出每个条目的 base64 密钥体（默认关闭，避免误打印）
  --format       输出格式：text（默认）/ json
  -h, --help     显示帮助
`, passphraseEnv)
	}

	opts := &cliOptions{}
	fs.StringVar(&opts.in, "in", "", "KV 文件路径")
	fs.StringVar(&opts.passphrase, "passphrase", "", "解密口令；为空时回退到环境变量")
	fs.StringVar(&opts.alias, "alias", "", "只读取该别名")
	fs.BoolVar(&opts.showKey, "show-key", false, "输出每个条目的 base64 密钥体")
	fs.StringVar(&opts.format, "format", "text", "输出格式：text|json")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if opts.passphrase == "" {
		opts.passphrase = os.Getenv(passphraseEnv)
	}
	return opts, nil
}

func (o *cliOptions) validate() error {
	if strings.TrimSpace(o.in) == "" {
		return errors.New("--in 是必填项")
	}
	if strings.TrimSpace(o.passphrase) == "" {
		return fmt.Errorf("缺少 passphrase：请通过 --passphrase 或环境变量 %s 提供", passphraseEnv)
	}
	switch o.format {
	case "", "text", "json":
	default:
		return fmt.Errorf("不支持的 --format: %s（仅 text|json）", o.format)
	}
	return nil
}
