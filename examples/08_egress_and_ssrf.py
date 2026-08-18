"""Lesson 8: authorize the resolved destination, including every redirect.

A model-selected URL is attacker-controlled input. Checking only its string misses
userinfo tricks, alternate ports, DNS rebinding, redirects, and hostnames that resolve
to loopback or cloud metadata addresses. Decide with an explicit destination policy
immediately before connecting, and pin the connection to the checked address.

This lesson plans requests but deliberately opens no socket.

Predict before running: does an allowlisted hostname still pass when DNS resolves it
to loopback, or to the cloud metadata address?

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

    def public_dns(_host: str) -> tuple[str, ...]:
        return ("93.184.216.34",)

    def loopback_dns(_host: str) -> tuple[str, ...]:
        return ("127.0.0.1",)

    def metadata_dns(_host: str) -> tuple[str, ...]:
        return ("169.254.169.254",)

    # The middle two URLs are identical to the first. Only the DNS answer differs, so
    # nothing about the URL string can distinguish them. The last one is rejected
    # before any lookup happens, which is a different control doing different work.
    safe = authorize_url("https://api.example.com/v1/status", policy, public_dns)
    loopback = authorize_url("https://api.example.com/v1/status", policy, loopback_dns)
    metadata = authorize_url("https://api.example.com/v1/status", policy, metadata_dns)
    plaintext = authorize_url("http://169.254.169.254/latest/meta-data", policy, public_dns)
    print("DESTINATION POLICY")
    print(f"  allowlisted name -> public: allowed={safe.allowed} ({safe.reason})")
    print(f"  allowlisted name -> loopback: allowed={loopback.allowed} ({loopback.reason})")
    print(f"  allowlisted name -> metadata: allowed={metadata.allowed} ({metadata.reason})")
    print(f"  metadata URL over http: allowed={plaintext.allowed} ({plaintext.reason})")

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
