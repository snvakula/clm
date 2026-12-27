#!/bin/sh
# CLM's acme.sh Cloudflare hook. Keep credentials and TXT values out of argv
# and never persist tokens in the acme.sh domain or account configuration.
dns_cf_add() {
    [ "$1" = "$CLM_CHALLENGE_RECORD" ] || return 1
    CLM_TXT_VALUE="$2" "$CLM_PYTHON" -m "$CLM_DNS_MODULE" add
}

dns_cf_rm() {
    [ "$1" = "$CLM_CHALLENGE_RECORD" ] || return 1
    CLM_TXT_VALUE="$2" "$CLM_PYTHON" -m "$CLM_DNS_MODULE" remove
}
