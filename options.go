package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"warpforge/internal/dns"
	"warpforge/internal/fileutil"
	"warpforge/internal/warp"
)

// Never expand an invalid or ambiguous selection to the entire catalog.
func selectProviders(catalog []dns.ProviderSpec, keys []string) ([]dns.ProviderSpec, error) {
	if len(catalog) == 0 {
		return nil, errors.New("empty DNS catalog")
	}
	if len(keys) == 0 || len(keys) == 1 && strings.EqualFold(strings.TrimSpace(keys[0]), "all") {
		return catalog, nil
	}
	out := make([]dns.ProviderSpec, 0, len(keys))
	seen := map[string]bool{}
	for _, q := range keys {
		p, ok := dns.FindProviderIn(catalog, q)
		if !ok || strings.EqualFold(strings.TrimSpace(q), "all") {
			return nil, fmt.Errorf(tr("неизвестный или неоднозначный DNS-сервис %q", "unknown or ambiguous DNS service %q"), q)
		}
		if !seen[p.Key] {
			out = append(out, p)
			seen[p.Key] = true
		}
	}
	return out, nil
}

func sameFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	x, e1 := filepath.Abs(a)
	y, e2 := filepath.Abs(b)
	if e1 == nil && e2 == nil && (x == y || runtime.GOOS == "windows" && strings.EqualFold(x, y)) {
		return true
	}
	ai, e1 := os.Stat(a)
	bi, e2 := os.Stat(b)
	return e1 == nil && e2 == nil && os.SameFile(ai, bi)
}

func checkOutputs(path, account, catalog string, overwrite bool) error {
	catalog, _ = dns.CatalogPath(catalog)
	if sameFile(path, account) || sameFile(path, catalog) || sameFile(account, catalog) || sameFile(path, "warp-account.json") || sameFile(path, dns.DefaultProvidersFile) {
		return errors.New(tr("конфиг, кэш аккаунта и каталог DNS должны быть разными файлами", "configuration, account and DNS catalog must use different files"))
	}
	if err := fileutil.CheckTarget(path, overwrite); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf(tr("%w. Выберите другое имя или явно разрешите замену (--overwrite)", "%w. Choose another filename or confirm replacement (--overwrite)"), err)
		}
		return err
	}
	return nil
}

func saveConfig(path, text string, overwrite bool) error {
	if overwrite {
		return fileutil.WriteFile(path, []byte(text), 0600)
	}
	return fileutil.CreateFile(path, []byte(text), 0600)
}

type registerOptions struct {
	AccountPath string `json:"account_path"`
	Fresh       bool   `json:"fresh"`
	Reuse       bool   `json:"reuse"` // The 0.1.3 GUI sends this. Reuse is now the default.
	Rotate      bool   `json:"rotate"`
	Proxy       string `json:"proxy"`
	BypassMark  string `json:"bypass_mark"`
}

func (opt registerOptions) check() error {
	if opt.Reuse && opt.Rotate {
		return errors.New("cannot both reuse and rotate an account key")
	}
	if opt.Fresh && opt.Rotate {
		return errors.New(tr("выберите только один режим: --fresh или --rotate", "choose either --fresh or --rotate"))
	}
	if err := warp.ValidateProxyURL(opt.Proxy); err != nil {
		return err
	}
	if opt.Rotate && opt.AccountPath == "" {
		return errors.New("--rotate requires an account file")
	}
	if opt.AccountPath != "" {
		if sameFile(opt.AccountPath, dns.DefaultProvidersFile) {
			return errors.New("account path points to the DNS catalog")
		}
		_, statErr := os.Lstat(opt.AccountPath)
		if opt.Rotate || statErr == nil {
			// A fresh registration may replace a valid cache only. Never
			// overwrite unrelated documents or a possibly recoverable cache.
			if _, err := warp.LoadAccount(opt.AccountPath); err != nil {
				return err
			}
			if !opt.Fresh && !opt.Rotate {
				return nil
			}
		}
		return fileutil.CheckTarget(opt.AccountPath, opt.Fresh || opt.Rotate)
	}
	return nil
}

// An existing profile is reused unchanged. Never rotate credentials just to
// preview a config or run a test.
func (opt registerOptions) account(ctx context.Context, mark uint32) (warp.Account, error) {
	if err := opt.check(); err != nil {
		return warp.Account{}, err
	}
	if err := ctx.Err(); err != nil {
		return warp.Account{}, err
	}
	if opt.AccountPath != "" && !opt.Rotate && !opt.Fresh {
		if acct, err := warp.LoadAccount(opt.AccountPath); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return acct, err
		}
	}
	client, err := warp.NewDirectHTTPClient(opt.Proxy, mark, 15*time.Second)
	if err != nil {
		return warp.Account{}, err
	}
	defer client.CloseIdleConnections()
	register := warp.LoadOrRegister
	if opt.Rotate {
		register = warp.RotateOrRegister
	}
	acct, err := register(ctx, client, opt.AccountPath, opt.Fresh)
	if err != nil {
		return warp.Account{}, err
	}
	if opt.AccountPath != "" {
		save := warp.CreateAccount
		if opt.Rotate || opt.Fresh {
			save = warp.SaveAccount
		}
		if err := save(opt.AccountPath, acct); err != nil {
			return warp.Account{}, fmt.Errorf("save WARP account: %w", err)
		}
	}
	return acct, nil
}

// Retain the full cached profile for future exports. Operate on a copy when
// the user selects IPv4-only. Omitted API fields keep legacy behaviour.
func tunnelAccount(a warp.Account, ipv6 *bool, mtu int) (warp.Account, error) {
	if ipv6 != nil {
		if !*ipv6 {
			a.IPv6 = ""
		} else if a.IPv6 == "" {
			return warp.Account{}, errors.New("the WARP account has no IPv6 address")
		} else if mtu != 0 && mtu < 1280 {
			return warp.Account{}, errors.New("IPv6 requires MTU >= 1280")
		}
	}
	return a, nil
}
