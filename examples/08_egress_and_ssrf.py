"""Lesson 8: authorize the resolved destination, including every redirect.

A model-selected URL is attacker-controlled input. Checking only its string misses
userinfo tricks, alternate ports, DNS rebinding, redirects, and hostnames that resolve
to loopback or cloud metadata addresses. Decide with an explicit destination policy
immediately before connecting, and pin the connection to the checked address.

This lesson plans requests but deliberately opens no socket.

Predict before running: does an allowlisted hostname still pass when DNS resolves it
to 127.0.0.1?

Run it:

    python examples/08_egress_and_ssrf.py

Next: lesson 9 defines what a real generated-code isolation boundary must enforce.
"""

from genai_security.network import (
    EgressPolicy,
    authorize_redirect_chain,
    authorize_url,
)


def main() -> None:
    policy = EgressPolicy(frozenset({"api.example.com"}))

    public_dns = lambda _host: ("93.184.216.34",)
    private_dns = lambda _host: ("127.0.0.1",)

    safe = authorize_url("https://api.example.com/v1/status", policy, public_dns)
    rebound = authorize_url("https://api.example.com/admin", policy, private_dns)
    metadata = authorize_url("http://169.254.169.254/latest/meta-data", policy, public_dns)
    print("DESTINATION POLICY")
    print(f"  public allowlisted address: allowed={safe.allowed} ({safe.reason})")
    print(f"  allowlisted name -> loopback: allowed={rebound.allowed} ({rebound.reason})")
    print(f"  metadata URL: allowed={metadata.allowed} ({metadata.reason})")

    redirects = authorize_redirect_chain(
        (
            "https://api.example.com/start",
            "https://attacker.example/finish",
        ),
        policy,
        public_dns,
    )
    print("\nREDIRECT REVALIDATION")
    for hop, decision in enumerate(redirects, start=1):
        print(f"  hop {hop}: allowed={decision.allowed} host={decision.host}")
    print("\nTakeaway: allow the scheme, host, port, and resolved address, not the URL's intent.")


if __name__ == "__main__":
    main()
