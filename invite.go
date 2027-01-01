package ap2p

import "encoding/json"

type InviteData struct {
	Secret    *RoomSecret
	Endpoints []string
}

func EncodeInviteFragment(secret *RoomSecret, param string) (string, error) {
	sh, err := secret.getHandle()
	if err != nil {
		return "", err
	}
	args := map[string]any{"secret": sh}
	if param != "" {
		args["param"] = param
	}
	raw, err := invoke("encode_invite_fragment", args, false)
	if err != nil {
		return "", err
	}
	var out string
	return out, json.Unmarshal(raw, &out)
}

func EncodeMultiInviteFragment(secret *RoomSecret, endpoints []string, param string) (string, error) {
	sh, err := secret.getHandle()
	if err != nil {
		return "", err
	}
	if endpoints == nil {
		endpoints = []string{}
	}
	args := map[string]any{"secret": sh, "endpoints": endpoints}
	if param != "" {
		args["param"] = param
	}
	raw, err := invoke("encode_multi_invite_fragment", args, false)
	if err != nil {
		return "", err
	}
	var out string
	return out, json.Unmarshal(raw, &out)
}

func ParseInviteFragment(fragment, param string) (*RoomSecret, bool) {
	args := map[string]any{"fragment": fragment}
	if param != "" {
		args["param"] = param
	}
	raw, err := invoke("parse_invite_fragment", args, false)
	if err != nil || string(raw) == "null" {
		return nil, false
	}
	var out struct {
		Handle uint32 `json:"handle"`
	}
	if json.Unmarshal(raw, &out) != nil || out.Handle == 0 {
		return nil, false
	}
	return &RoomSecret{handle: out.Handle}, true
}

func ParseMultiInviteFragment(fragment, param string) (*InviteData, bool) {
	args := map[string]any{"fragment": fragment}
	if param != "" {
		args["param"] = param
	}
	raw, err := invoke("parse_multi_invite_fragment", args, false)
	if err != nil || string(raw) == "null" {
		return nil, false
	}
	var out struct {
		Secret    uint32   `json:"secret"`
		Endpoints []string `json:"endpoints"`
	}
	if json.Unmarshal(raw, &out) != nil || out.Secret == 0 {
		return nil, false
	}
	if out.Endpoints == nil {
		out.Endpoints = []string{}
	}
	return &InviteData{
		Secret:    &RoomSecret{handle: out.Secret},
		Endpoints: out.Endpoints,
	}, true
}

func ScrubbedURLWithoutFragment(rawURL string) (string, error) {
	raw, err := invoke("scrubbed_url_without_fragment", map[string]any{"url": rawURL}, false)
	if err != nil {
		return "", err
	}
	var out string
	return out, json.Unmarshal(raw, &out)
}
