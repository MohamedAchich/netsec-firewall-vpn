import copy, shutil, subprocess, pytest, yaml
from netsec.render import validate, nftables, wireguard, placeholder_keys

INV = yaml.safe_load(open("inventory.yaml"))


def test_validation_catches_mistakes():
    bad = copy.deepcopy(INV); bad["sites"][1]["lan"] = "192.168.10.128/25"
    with pytest.raises(ValueError, match="overlaps"): validate(bad)
    bad = copy.deepcopy(INV); bad["sites"][0]["port_forwards"][0]["to"] = "10.0.0.5"
    with pytest.raises(ValueError, match="not in its LAN"): validate(bad)


def test_rules_and_tunnels():
    inv = validate(copy.deepcopy(INV)); w, o = inv["sites"]
    rules = nftables(inv, w)
    assert "policy drop" in rules and "udp dport 51820 accept" in rules
    assert "ip daddr { 192.168.20.0/24 }" in rules and "dnat ip to 192.168.10.20" in rules
    conf = wireguard(inv, o, placeholder_keys(inv))
    assert "Endpoint = 203.0.113.10:51820" in conf and "AllowedIPs = 10.99.0.1/32, 192.168.10.0/24" in conf


@pytest.mark.skipif(not shutil.which("docker"), reason="docker needed to syntax-check with nft")
def test_nft_syntax_check(tmp_path):
    inv = validate(copy.deepcopy(INV))
    for s in inv["sites"]:
        (tmp_path / f"{s['name']}.nft").write_text(nftables(inv, s))
    for s in inv["sites"]:
        r = subprocess.run(["docker", "run", "--rm", "--cap-add", "NET_ADMIN", "-v", f"{tmp_path}:/r:ro", "alpine:3.20", "sh", "-c",
                            f"apk add -q nftables >/dev/null && nft -c -f /r/{s['name']}.nft"], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
