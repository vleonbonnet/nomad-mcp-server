// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func validBase() *Config {
	return &Config{MCPCORSMode: "strict", TransportMode: "stdio", LogLevel: "info", Enterprise: "auto",
		MaxLogBytes: 1, RateLimitGlobal: "1:1", RateLimitSession: "1:1"}
}

func TestPermissionCheckSettings(t *testing.T) {
	c := validBase()
	require.NoError(t, c.Validate(), "off by default")

	c.PermissionAddr = "127.0.0.1:8090"
	require.ErrorContains(t, c.Validate(), EnvPermissionTokenFile)

	c.PermissionTokenFile = "/run/secrets/permission"
	require.ErrorContains(t, c.Validate(), EnvKnownImagesFile)

	c.KnownImagesFile = "/local/known-images"
	require.ErrorContains(t, c.Validate(), EnvControlNamespace)

	c.ControlNamespace = DefaultControlNamespace
	c.OrdinaryNamespaces = []string{DefaultOrdinaryNamespaces}
	require.NoError(t, c.Validate())

	for _, set := range []func(*Config){
		func(c *Config) { c.AllowVariableReads = true },
		func(c *Config) { c.AllowTokenSecrets = true },
		func(c *Config) { c.EnableACL = true },
	} {
		bad := *c
		set(&bad)
		require.Error(t, bad.Validate(), "secrets and ACL tools must stay off with the check on")
	}

	tokenOnly := validBase()
	tokenOnly.PermissionTokenFile = "/x"
	require.Error(t, tokenOnly.Validate())

	imagesOnly := validBase()
	imagesOnly.KnownImagesFile = "/x"
	require.ErrorContains(t, imagesOnly.Validate(), EnvKnownImagesFile)
}

func TestNamespaceSettings(t *testing.T) {
	base := func() *Config {
		c := validBase()
		c.PermissionAddr, c.PermissionTokenFile, c.KnownImagesFile = "127.0.0.1:8090", "/t", "/k"
		c.OrdinaryNamespaces, c.ControlNamespace = []string{"default"}, "adun"
		return c
	}
	require.NoError(t, base().Validate())

	for name, set := range map[string]func(*Config){
		"wildcard control":    func(c *Config) { c.ControlNamespace = "*" },
		"no control":          func(c *Config) { c.ControlNamespace = "" },
		"wildcard ordinary":   func(c *Config) { c.OrdinaryNamespaces = []string{"default", "*"} },
		"control is ordinary": func(c *Config) { c.OrdinaryNamespaces = []string{"default", "adun"} },
	} {
		c := base()
		set(c)
		require.Error(t, c.Validate(), name)
	}

	none := base()
	none.OrdinaryNamespaces = nil
	require.NoError(t, none.Validate(), "with no ordinary namespace, every write asks at the high tier")
}

func TestNamespaceDefaults(t *testing.T) {
	require.Equal(t, []string{"default"}, splitList(DefaultOrdinaryNamespaces))
	require.Equal(t, "adun", DefaultControlNamespace)
}

func TestValidateLoopbackAddr(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:8090", "127.0.0.2:1", "[::1]:8090", "127.0.0.1:0"} {
		require.NoError(t, ValidateLoopbackAddr(ok), ok)
	}
	for _, bad := range []string{"0.0.0.0:8090", "localhost:8090", "[::]:8090", "10.0.0.1:8090",
		"127.0.0.1", "127.0.0.1:http", "127.0.0.1:70000", ":8090", "example.com:80"} {
		require.Error(t, ValidateLoopbackAddr(bad), bad)
	}
}
