package parser

import (
	"context"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

const clashDetourSubscription = `
proxies:
  - name: HongKong
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: Japan
    type: socks5
    server: 127.0.0.1
    port: 1081
    dialer-proxy: HongKong
`

const clashExternalDetourSubscription = `
proxies:
  - name: HongKong
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: Japan
    type: socks5
    server: 127.0.0.1
    port: 1081
    dialer-proxy: external
`

func TestOverrideAnyTLSOptions(t *testing.T) {
	testCases := []struct {
		name                   string
		clientMetadata         *string
		disableReuse           bool
		override               *option.OverrideAnyTLSOptions
		expectedClientMetadata *string
		expectedDisableReuse   bool
	}{
		{
			name: "preserve unset",
		},
		{
			name:                   "preserve value",
			clientMetadata:         common.Ptr("original-client/1.0"),
			disableReuse:           true,
			expectedClientMetadata: common.Ptr("original-client/1.0"),
			expectedDisableReuse:   true,
		},
		{
			name:           "clear",
			clientMetadata: common.Ptr("original-client/1.0"),
			disableReuse:   true,
			override: &option.OverrideAnyTLSOptions{
				ClientMetadata: common.Ptr(""),
				DisableReuse:   common.Ptr(false),
			},
			expectedClientMetadata: common.Ptr(""),
		},
		{
			name: "replace",
			override: &option.OverrideAnyTLSOptions{
				ClientMetadata: common.Ptr("custom-client/1.0"),
				DisableReuse:   common.Ptr(true),
			},
			expectedClientMetadata: common.Ptr("custom-client/1.0"),
			expectedDisableReuse:   true,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			outbounds := overrideOutbounds([]option.Outbound{{
				Type: C.TypeAnyTLS,
				Options: &option.AnyTLSOutboundOptions{
					ClientMetadata: testCase.clientMetadata,
					DisableReuse:   testCase.disableReuse,
				},
			}}, nil, nil, testCase.override, nil)
			options := outbounds[0].Options.(*option.AnyTLSOutboundOptions)
			require.Equal(t, testCase.expectedClientMetadata, options.ClientMetadata)
			require.Equal(t, testCase.expectedDisableReuse, options.DisableReuse)
		})
	}
}

func TestOverrideDialerInternalDetourKept(t *testing.T) {
	options := overrideDialerOption(option.DialerOptions{
		Detour: "HongKong",
	}, nil, []string{"HongKong"})
	require.Equal(t, "HongKong", options.Detour)
}

func TestOverrideDialerExternalDetourCleared(t *testing.T) {
	options := overrideDialerOption(option.DialerOptions{
		Detour: "external",
	}, nil, []string{"HongKong"})
	require.Empty(t, options.Detour)
}

func TestParseSubscriptionKeepsSourceTagsAndInternalDetour(t *testing.T) {
	outbounds, endpoints, err := ParseSubscription(context.Background(), clashDetourSubscription, nil, nil, nil, nil)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 2)
	require.Equal(t, "HongKong", outbounds[0].Tag)
	require.Equal(t, "Japan", outbounds[1].Tag)
	require.Equal(t, "HongKong", outbounds[1].Options.(*option.SOCKSOutboundOptions).Detour)
}

func TestParseSubscriptionClearsExternalDetour(t *testing.T) {
	outbounds, _, err := ParseSubscription(context.Background(), clashExternalDetourSubscription, nil, nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, "HongKong", outbounds[0].Tag)
	require.Equal(t, "Japan", outbounds[1].Tag)
	require.Empty(t, outbounds[1].Options.(*option.SOCKSOutboundOptions).Detour)
}

func TestOverrideEndpoints(t *testing.T) {
	t.Parallel()
	newEndpoints := func(initialOnDemand bool) []option.Endpoint {
		dialer := option.DialerOptions{
			Detour: "upstream",
			AbstractDialerOptions: option.AbstractDialerOptions{
				BindInterface: "eth0",
				ReuseAddr:     true,
			},
		}
		return []option.Endpoint{
			{
				Type: C.TypeWireGuard,
				Tag:  "wg",
				Options: &option.WireGuardEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeTailscale,
				Tag:  "ts",
				Options: &option.TailscaleEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeMASQUEClient,
				Tag:  "masque",
				Options: &option.MASQUEClientEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeOpenVPNClient,
				Tag:  "ovpn",
				Options: &option.OpenVPNClientEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeOpenConnect,
				Tag:  "oc",
				Options: &option.OpenConnectEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type:    C.TypeMASQUEServer,
				Tag:     "masque-srv",
				Options: &option.MASQUEServerEndpointOptions{},
			},
		}
	}

	extract := func(t *testing.T, ep option.Endpoint) (option.DialerOptions, bool) {
		t.Helper()
		switch opts := ep.Options.(type) {
		case *option.WireGuardEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.TailscaleEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.MASQUEClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.OpenVPNClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.OpenConnectEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		default:
			t.Fatalf("unexpected endpoint options type %T", ep.Options)
			return option.DialerOptions{}, false
		}
	}

	testCases := []struct {
		name            string
		initialOnDemand bool
		overrideDialer  *option.OverrideDialerOptions
		overrideEP      *option.OverrideEndpointOptions
		wantOnDemand    bool
		wantBindIface   string
	}{
		{
			name:            "nil override preserves false and qualifies internal detour",
			initialOnDemand: false,
			wantOnDemand:    false,
			wantBindIface:   "eth0",
		},
		{
			name:            "nil override preserves true",
			initialOnDemand: true,
			wantOnDemand:    true,
			wantBindIface:   "eth0",
		},
		{
			name:            "empty override preserves true",
			initialOnDemand: true,
			overrideEP:      &option.OverrideEndpointOptions{},
			wantOnDemand:    true,
			wantBindIface:   "eth0",
		},
		{
			name:            "explicit true overrides false and dialer override applies",
			initialOnDemand: false,
			overrideDialer: &option.OverrideDialerOptions{
				BindInterface: common.Ptr("en0"),
			},
			overrideEP:    &option.OverrideEndpointOptions{OnDemand: common.Ptr(true)},
			wantOnDemand:  true,
			wantBindIface: "en0",
		},
		{
			name:            "explicit false overrides true",
			initialOnDemand: true,
			overrideEP:      &option.OverrideEndpointOptions{OnDemand: common.Ptr(false)},
			wantOnDemand:    false,
			wantBindIface:   "eth0",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			eps := overrideEndpoints(
				newEndpoints(tc.initialOnDemand),
				tc.overrideDialer,
				tc.overrideEP,
				[]string{"upstream", "wg", "ts", "masque", "ovpn", "oc", "masque-srv"},
			)
			require.Len(t, eps, 6)
			for _, ep := range eps[:5] {
				dialerOpts, onDemand := extract(t, ep)
				require.Equal(t, tc.wantOnDemand, onDemand, ep.Type)
				require.Equal(t, "upstream", dialerOpts.Detour, ep.Type)
				require.Equal(t, tc.wantBindIface, dialerOpts.BindInterface, ep.Type)
				require.True(t, dialerOpts.ReuseAddr, ep.Type)
			}
			require.Equal(t, &option.MASQUEServerEndpointOptions{}, eps[5].Options)
		})
	}
}

func TestParseSubscriptionEndpointsIgnoreOverrideTLS(t *testing.T) {
	t.Parallel()
	outReg := outbound.NewRegistry()
	outbound.Register[option.TrojanOutboundOptions](outReg, C.TypeTrojan, nil)
	epReg := endpoint.NewRegistry()
	endpoint.Register[option.MASQUEClientEndpointOptions](epReg, C.TypeMASQUEClient, nil)
	endpoint.Register[option.OpenVPNClientEndpointOptions](epReg, C.TypeOpenVPNClient, nil)
	endpoint.Register[option.OpenConnectEndpointOptions](epReg, C.TypeOpenConnect, nil)

	ctx := context.Background()
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
	ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)

	const payload = `{
		"outbounds": [
			{
				"type": "trojan",
				"tag": "tr",
				"server": "127.0.0.1",
				"server_port": 443,
				"password": "secret",
				"tls": {
					"enabled": true,
					"server_name": "trojan.example.com"
				}
			}
		],
		"endpoints": [
			{
				"type": "masque-client",
				"tag": "mq",
				"server": "192.0.2.1",
				"server_port": 443,
				"tls": {
					"enabled": true,
					"server_name": "masque.example.com",
					"insecure": false
				}
			},
			{
				"type": "openvpn-client",
				"tag": "ovpn",
				"server": "192.0.2.2",
				"server_port": 1194,
				"tls": {
					"server_name": "ovpn.example.com"
				}
			},
			{
				"type": "openconnect",
				"tag": "oc",
				"server": "https://192.0.2.3",
				"tls": {
					"server_name": "oc.example.com",
					"insecure": false
				}
			}
		]
	}`

	outbounds, endpoints, err := ParseSubscription(
		ctx,
		payload,
		&option.OverrideDialerOptions{BindInterface: common.Ptr("en0")},
		&option.OverrideTLSOptions{
			Enabled:              common.Ptr(false),
			ServerName:           common.Ptr("override.example.com"),
			Insecure:             common.Ptr(true),
			CertificatePinSHA256: common.Ptr(strings.Repeat("ab", 32)),
		},
		nil,
		&option.OverrideEndpointOptions{OnDemand: common.Ptr(true)},
	)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
	require.Len(t, endpoints, 3)

	trOpts := outbounds[0].Options.(*option.TrojanOutboundOptions)
	require.Equal(t, "en0", trOpts.BindInterface)
	require.Equal(t, &option.OutboundTLSOptions{}, trOpts.TLS)

	mqOpts := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
	require.True(t, mqOpts.OnDemand)
	require.Equal(t, "en0", mqOpts.BindInterface)
	require.Equal(t, &option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: "masque.example.com",
		Insecure:   false,
	}, mqOpts.TLS)

	ovpnOpts := endpoints[1].Options.(*option.OpenVPNClientEndpointOptions)
	require.True(t, ovpnOpts.OnDemand)
	require.Equal(t, "en0", ovpnOpts.BindInterface)
	require.Equal(t, &option.OpenVPNOutboundTLSOptions{
		ServerName: "ovpn.example.com",
	}, ovpnOpts.TLS)

	ocOpts := endpoints[2].Options.(*option.OpenConnectEndpointOptions)
	require.True(t, ocOpts.OnDemand)
	require.Equal(t, "en0", ocOpts.BindInterface)
	require.Equal(t, option.OpenConnectTLSOptions{
		ServerName: "oc.example.com",
		Insecure:   false,
	}, ocOpts.TLS)
}

func TestOverrideEndpointsPreservesExternalDetour(t *testing.T) {
	t.Parallel()
	epReg := endpoint.NewRegistry()
	endpoint.Register[option.MASQUEClientEndpointOptions](epReg, C.TypeMASQUEClient, nil)
	endpoint.Register[option.OpenVPNClientEndpointOptions](epReg, C.TypeOpenVPNClient, nil)
	endpoint.Register[option.OpenConnectEndpointOptions](epReg, C.TypeOpenConnect, nil)

	ctx := service.ContextWith[option.EndpointOptionsRegistry](context.Background(), epReg)
	const payload = `{
		"endpoints": [
			{
				"type": "masque-client",
				"tag": "mq",
				"server": "192.0.2.1",
				"server_port": 443,
				"detour": "corp-egress"
			},
			{
				"type": "openvpn-client",
				"tag": "ovpn",
				"server": "192.0.2.2",
				"server_port": 1194,
				"detour": "corp-egress"
			},
			{
				"type": "openconnect",
				"tag": "oc",
				"server": "https://192.0.2.3",
				"detour": "corp-egress"
			},
			{
				"type": "masque-client",
				"tag": "mq-empty-detour",
				"server": "192.0.2.4",
				"server_port": 443
			}
		]
	}`

	_, endpoints, err := ParseSubscription(
		ctx,
		payload,
		&option.OverrideDialerOptions{Detour: common.Ptr("fallback-egress")},
		nil,
		nil,
		&option.OverrideEndpointOptions{OnDemand: common.Ptr(true)},
	)
	require.NoError(t, err)
	require.Len(t, endpoints, 4)

	mq := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, "corp-egress", mq.Detour)
	require.True(t, mq.OnDemand)

	ovpn := endpoints[1].Options.(*option.OpenVPNClientEndpointOptions)
	require.Equal(t, "corp-egress", ovpn.Detour)
	require.True(t, ovpn.OnDemand)

	oc := endpoints[2].Options.(*option.OpenConnectEndpointOptions)
	require.Equal(t, "corp-egress", oc.Detour)
	require.True(t, oc.OnDemand)

	mqEmpty := endpoints[3].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, "fallback-egress", mqEmpty.Detour)
	require.True(t, mqEmpty.OnDemand)
}

func TestParseSubscriptionNullYAMLDocumentDoesNotPanic(t *testing.T) {
	t.Parallel()
	for _, payload := range []string{"null", "~", "# comment only\n"} {
		t.Run(payload, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, _, err := ParseSubscription(context.Background(), payload, nil, nil, nil, nil)
				require.ErrorContains(t, err, "no servers found")
			})
		})
	}
}
