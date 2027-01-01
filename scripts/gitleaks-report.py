#!/usr/bin/env python3
"""gitleaks-report.py — sanitize a gitleaks JSON report and summarize it.

Usage: gitleaks-report.py <report.json>

Rewrites the report atomically in place so it is safe to upload as a CI artifact:
  * keeps only validated coordinate, commit, date and entropy fields,
  * displays trusted built-in Gitleaks 8.30.1 rule identifiers as-is and
    replaces any custom or unrecognized RuleID with an opaque SHA-256 digest
    (custom-rule#<16-hex>), omitting free-form Description and Tags so sensitive
    text in a repository's custom rule metadata is never republished,
  * replaces repository-supplied path fields (File, SymlinkFile) and the
    Fingerprint with deterministic opaque SHA-256 identifiers (path#<16-hex>),
  * forces every finding's Secret to "REDACTED",
  * omits Match, Line, and commit Author, Email and Message.
Then prints one GitHub "::error" annotation per finding and appends a summary
table to $GITHUB_STEP_SUMMARY when set.

Exit status: 0 when the report has no findings, 3 when it has any (sanitized),
2 when the report is missing or not a JSON list of objects or anything goes
wrong. 1 is never returned on purpose: it is what an uncaught Python exception
exits with, so the caller can tell a crash from a sanitized report with findings.
"""
import hashlib
import json
import os
import re
import sys

# Trusted built-in rule identifiers from Gitleaks v8.30.1 (config/gitleaks.toml).
BUILTIN_RULE_IDS = frozenset(
    {
        "1password-secret-key", "1password-service-account-token", "adafruit-api-key", "adobe-client-id",
        "adobe-client-secret", "age-secret-key", "airtable-api-key", "airtable-personnal-access-token",
        "algolia-api-key", "alibaba-access-key-id", "alibaba-secret-key", "anthropic-admin-api-key",
        "anthropic-api-key", "artifactory-api-key", "artifactory-reference-token", "asana-client-id",
        "asana-client-secret", "atlassian-api-token", "authress-service-client-access-key", "aws-access-token",
        "aws-amazon-bedrock-api-key-long-lived", "aws-amazon-bedrock-api-key-short-lived", "azure-ad-client-secret", "beamer-api-token",
        "bitbucket-client-id", "bitbucket-client-secret", "bittrex-access-key", "bittrex-secret-key",
        "cisco-meraki-api-key", "clickhouse-cloud-api-secret-key", "clojars-api-token", "cloudflare-api-key",
        "cloudflare-global-api-key", "cloudflare-origin-ca-key", "codecov-access-token", "cohere-api-token",
        "coinbase-access-token", "confluent-access-token", "confluent-secret-key", "contentful-delivery-api-token",
        "curl-auth-header", "curl-auth-user", "databricks-api-token", "datadog-access-token",
        "defined-networking-api-token", "digitalocean-access-token", "digitalocean-pat", "digitalocean-refresh-token",
        "discord-api-token", "discord-client-id", "discord-client-secret", "doppler-api-token",
        "droneci-access-token", "dropbox-api-token", "dropbox-long-lived-api-token", "dropbox-short-lived-api-token",
        "duffel-api-token", "dynatrace-api-token", "easypost-api-token", "easypost-test-api-token",
        "etsy-access-token", "facebook-access-token", "facebook-page-access-token", "facebook-secret",
        "fastly-api-token", "finicity-api-token", "finicity-client-secret", "finnhub-access-token",
        "flickr-access-token", "flutterwave-encryption-key", "flutterwave-public-key", "flutterwave-secret-key",
        "flyio-access-token", "frameio-api-token", "freemius-secret-key", "freshbooks-access-token",
        "gcp-api-key", "generic-api-key", "github-app-token", "github-fine-grained-pat",
        "github-oauth", "github-pat", "github-refresh-token", "gitlab-cicd-job-token",
        "gitlab-deploy-token", "gitlab-feature-flag-client-token", "gitlab-feed-token", "gitlab-incoming-mail-token",
        "gitlab-kubernetes-agent-token", "gitlab-oauth-app-secret", "gitlab-pat", "gitlab-pat-routable",
        "gitlab-ptt", "gitlab-rrt", "gitlab-runner-authentication-token", "gitlab-runner-authentication-token-routable",
        "gitlab-scim-token", "gitlab-session-cookie", "gitter-access-token", "gocardless-api-token",
        "grafana-api-key", "grafana-cloud-api-token", "grafana-service-account-token", "harness-api-key",
        "hashicorp-tf-api-token", "hashicorp-tf-password", "heroku-api-key", "heroku-api-key-v2",
        "hubspot-api-key", "huggingface-access-token", "huggingface-organization-api-token", "infracost-api-token",
        "intercom-api-key", "intra42-client-secret", "jfrog-api-key", "jfrog-identity-token",
        "jwt", "jwt-base64", "kraken-access-token", "kubernetes-secret-yaml",
        "kucoin-access-token", "kucoin-secret-key", "launchdarkly-access-token", "linear-api-key",
        "linear-client-secret", "linkedin-client-id", "linkedin-client-secret", "lob-api-key",
        "lob-pub-api-key", "looker-client-id", "looker-client-secret", "mailchimp-api-key",
        "mailgun-private-api-token", "mailgun-pub-key", "mailgun-signing-key", "mapbox-api-token",
        "mattermost-access-token", "maxmind-license-key", "messagebird-api-token", "messagebird-client-id",
        "microsoft-teams-webhook", "netlify-access-token", "new-relic-browser-api-token", "new-relic-insert-key",
        "new-relic-user-api-id", "new-relic-user-api-key", "notion-api-token", "npm-access-token",
        "nuget-config-password", "nytimes-access-token", "octopus-deploy-api-key", "okta-access-token",
        "openai-api-key", "openshift-user-token", "perplexity-api-key", "pkcs12-file",
        "plaid-api-token", "plaid-client-id", "plaid-secret-key", "planetscale-api-token",
        "planetscale-oauth-token", "planetscale-password", "postman-api-token", "prefect-api-token",
        "private-key", "privateai-api-token", "pulumi-api-token", "pypi-upload-token",
        "rapidapi-access-token", "readme-api-token", "rubygems-api-token", "scalingo-api-token",
        "sendbird-access-id", "sendbird-access-token", "sendgrid-api-token", "sendinblue-api-token",
        "sentry-access-token", "sentry-org-token", "sentry-user-token", "settlemint-application-access-token",
        "settlemint-personal-access-token", "settlemint-service-access-token", "shippo-api-token", "shopify-access-token",
        "shopify-custom-access-token", "shopify-private-app-access-token", "shopify-shared-secret", "sidekiq-secret",
        "sidekiq-sensitive-url", "slack-app-token", "slack-bot-token", "slack-config-access-token",
        "slack-config-refresh-token", "slack-legacy-bot-token", "slack-legacy-token", "slack-legacy-workspace-token",
        "slack-user-token", "slack-webhook-url", "snyk-api-token", "sonar-api-token",
        "sourcegraph-access-token", "square-access-token", "squarespace-access-token", "stripe-access-token",
        "sumologic-access-id", "sumologic-access-token", "telegram-bot-api-token", "travisci-access-token",
        "twilio-api-key", "twitch-api-token", "twitter-access-secret", "twitter-access-token",
        "twitter-api-key", "twitter-api-secret", "twitter-bearer-token", "typeform-api-token",
        "vault-batch-token", "vault-service-token", "yandex-access-token", "yandex-api-key",
        "yandex-aws-access-token", "zendesk-secret-key",
    }
)

_HEX_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T[0-9:.+-]+Z?$")


def _digest16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def opaque_path(value: object) -> str:
    """Return a deterministic opaque identifier for a non-empty repository path."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    return f"path#{_digest16(text)}"


def sanitize_rule_id(value: object) -> str:
    """Keep trusted built-in rule IDs; replace custom/unknown IDs with an opaque digest."""
    text = "" if value is None else str(value)
    if text in BUILTIN_RULE_IDS:
        return text
    if not text:
        return "custom-rule#unknown"
    return f"custom-rule#{_digest16(text)}"


def safe_int(value: object, default: int = 1) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return default


def esc_prop(value: object) -> str:
    """Escape a workflow-command property value."""
    return (
        str(value)
        .replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def esc_data(value: object) -> str:
    """Escape workflow-command message data."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def cell(value: object) -> str:
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("gitleaks-report: usage: gitleaks-report.py <report.json>", file=sys.stderr)
        return 2
    path = argv[1]
    try:
        with open(path, encoding="utf-8") as fh:
            findings = json.load(fh)
    except (OSError, ValueError):
        print("gitleaks-report: cannot read or parse JSON report", file=sys.stderr)
        return 2
    if findings is None:
        findings = []
    if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
        print("gitleaks-report: report is not a JSON list of objects", file=sys.stderr)
        return 2

    merge_tree_commit = os.environ.get("GITLEAKS_MERGE_TREE_COMMIT", "").strip()
    cand_tree_commit = os.environ.get("GITLEAKS_CANDIDATE_TREE_COMMIT", "").strip()
    synth_labels: dict[str, str] = {}
    if merge_tree_commit:
        synth_labels[merge_tree_commit] = "merge-tree"
    if cand_tree_commit:
        synth_labels[cand_tree_commit] = "candidate-merge"

    sanitized: list[dict[str, object]] = []
    for f in findings:
        rule_id = sanitize_rule_id(f.get("RuleID"))
        loc = opaque_path(f.get("File", "")) or "path#unknown"
        sym = opaque_path(f.get("SymlinkFile", ""))
        raw_commit = str(f.get("Commit", ""))
        is_synth = raw_commit in synth_labels
        if is_synth:
            commit = synth_labels[raw_commit]
        else:
            commit = raw_commit if _HEX_COMMIT_RE.fullmatch(raw_commit) else "unknown"
        start_line = safe_int(f.get("StartLine"), 1)
        clean: dict[str, object] = {
            "RuleID": rule_id,
            "StartLine": start_line,
            "EndLine": safe_int(f.get("EndLine"), start_line),
            "StartColumn": safe_int(f.get("StartColumn"), 0),
            "EndColumn": safe_int(f.get("EndColumn"), 0),
            "File": loc,
            "SymlinkFile": sym,
            "Commit": commit,
        }
        entropy = f.get("Entropy")
        if isinstance(entropy, (int, float)) and not isinstance(entropy, bool):
            clean["Entropy"] = float(entropy)
        if not is_synth:
            raw_date = f.get("Date")
            if isinstance(raw_date, str) and _ISO_DATE_RE.fullmatch(raw_date):
                clean["Date"] = raw_date
        clean["Fingerprint"] = f"{commit}:{loc}:{rule_id}:{start_line}"
        clean["Secret"] = "REDACTED"
        sanitized.append(clean)

    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(sanitized, fh, indent=2)
        fh.write("\n")
    os.replace(tmp_path, path)

    synth_label_values = frozenset(synth_labels.values())
    for f in sanitized:
        start_line = f.get("StartLine", 1)
        rule_id = f.get("RuleID", "")
        loc = f.get("File", "path#unknown")
        commit_str = str(f.get("Commit", ""))
        short_commit = commit_str if commit_str in synth_label_values else commit_str[:12]
        print(
            "::error line=%s,title=gitleaks %s::Possible secret (%s) in commit %s (%s:%s). "
            "Secret and path redacted; inspect the commit locally or see the gitleaks-report artifact."
            % (
                esc_prop(start_line),
                esc_prop(rule_id),
                esc_data(rule_id),
                esc_data(short_commit),
                esc_data(loc),
                esc_data(start_line),
            )
        )

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            if sanitized:
                fh.write("## gitleaks: %d finding(s)\n\n" % len(sanitized))
                fh.write("| Rule | Location | Line | Commit |\n|---|---|---|---|\n")
                for f in sanitized:
                    commit_str = str(f.get("Commit", ""))
                    disp_commit = (
                        commit_str if commit_str in synth_label_values else commit_str[:12]
                    )
                    fh.write(
                        "| %s | %s | %s | %s |\n"
                        % (
                            cell(f.get("RuleID", "")),
                            cell(f.get("File", "")),
                            cell(f.get("StartLine", "")),
                            cell(disp_commit),
                        )
                    )
                fh.write(
                    "\nSecrets, file paths and custom rule metadata are redacted. "
                    "Inspect the commit locally; see docs/gitleaks.md to allowlist a known "
                    "test fixture, or rotate anything real.\n"
                )
            else:
                fh.write("## gitleaks: no findings\n")
    return 3 if sanitized else 0


if __name__ == "__main__":
    try:
        code = main(sys.argv)
    except Exception as exc:  # report a crash as exit 2, never as a status that means "sanitized"
        print("gitleaks-report: unexpected error: %s" % type(exc).__name__, file=sys.stderr)
        code = 2
    sys.exit(code)
