#!/bin/sh
# Stands in for the four official CLIs in the runner tests. The model name picks the scenario.
# It reports what it got beside its private home, because the home is gone after the turn.

reports=${HOME%/*}
if [ -n "$CLAUDE_CONFIG_DIR" ]; then
    engine=claude login=$CLAUDE_CONFIG_DIR/.credentials.json
elif [ -n "$CODEX_HOME" ]; then
    engine=codex login=$CODEX_HOME/auth.json
elif [ -n "$GROK_HOME" ]; then
    engine=grok login=$GROK_HOME/auth.json
else
    engine=agy login=$HOME/.gemini/antigravity-cli/antigravity-oauth-token
fi
for arg; do
    [ "$previous" = --model ] && scenario=$arg
    previous=$arg
done
token=$(grep -o 'vendor-access-token-[0-9]*' "$login")

tr '\0' '\n' <"/proc/$$/environ" >"$reports/env"
printf '%s\n' "$@" >"$reports/args"
cat >"$reports/stdin"
cp "$login" "$reports/login"
stat -c %a "$login" "$HOME" >"$reports/modes"
# The parent is the gateway. Its environment can hold the master keys.
if cat "/proc/$PPID/environ" >/dev/null 2>&1; then echo open; else echo closed; fi >"$reports/parent"

begin() {
    case $engine in
    agy) echo '{"event":"init"}' ;;
    claude)
        echo '{"type":"system","subtype":"init","tools":[],"mcp_servers":[],"apiKeySource":"none"}'
        echo '{"type":"stream_event","event":{"delta":{"type":"thinking_delta","thinking":"Hm."}}}'
        ;;
    codex) echo '{"type":"item.completed","item":{"type":"reasoning","text":"Hm."}}' ;;
    grok)
        echo '{"type":"available_commands","tools":[]}'
        echo '{"type":"thought","data":"Hm."}'
        ;;
    esac
}

say() {
    case $engine in
    agy) echo "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"agent_response\",\"text_delta\":\"$1\"}}" ;;
    claude) echo "{\"type\":\"stream_event\",\"event\":{\"delta\":{\"type\":\"text_delta\",\"text\":\"$1\"}}}" ;;
    codex) echo "{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"$1\"}}" ;;
    grok) echo "{\"type\":\"text\",\"data\":\"$1\"}" ;;
    esac
}

think() {
    case $engine in
    claude) echo "{\"type\":\"stream_event\",\"event\":{\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"$1\"}}}" ;;
    codex) echo "{\"type\":\"item.completed\",\"item\":{\"type\":\"reasoning\",\"text\":\"$1\"}}" ;;
    grok) echo "{\"type\":\"thought\",\"data\":\"$1\"}" ;;
    esac
}

# Fails with an error text that quotes the prompt, and with no status of its own.
refuse() {
    case $engine in
    agy)
        echo "error: $1" >&2
        echo "AGY_ERROR: {\"short_error\":\"$1\"}" >&2
        echo "{\"event\":\"result\",\"result\":{\"status\":\"ERROR\",\"error\":\"$1\"}}"
        ;;
    claude) echo "{\"type\":\"result\",\"is_error\":true,\"api_error_status\":400,\"result\":\"$1\"}" ;;
    codex) echo "{\"type\":\"turn.failed\",\"error\":{\"message\":\"$1\"}}" ;;
    grok) echo "{\"type\":\"error\",\"message\":\"$1\"}" ;;
    esac
    exit 1
}

usage='{"input_tokens":3,"output_tokens":2}'

# Counts one response of the model while the turn goes on.
spend() {
    case $engine in
    agy) echo "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"agent_response\",\"state\":\"DONE\",\"usage\":$usage}}" ;;
    claude) echo "{\"type\":\"stream_event\",\"event\":{\"type\":\"message_start\",\"message\":{\"usage\":$usage}}}" ;;
    grok) echo "{\"type\":\"usage\",\"usage\":$usage}" ;;
    esac
}

finish() {
    case $engine in
    agy) echo "{\"event\":\"result\",\"result\":{\"status\":\"SUCCESS\",\"usage\":$usage}}" ;;
    claude) echo "{\"type\":\"result\",\"is_error\":false,\"stop_reason\":\"end_turn\",\"usage\":$usage}" ;;
    codex) echo "{\"type\":\"turn.completed\",\"usage\":$usage}" ;;
    grok) echo "{\"type\":\"end\",\"stopReason\":\"end_turn\",\"usage\":$usage}" ;;
    esac
}

replace_token() {
    sed -i "s/$token/$1/" "$login"
}

# The child ignores SIGTERM and has no HOME, so only a kill of the whole process group ends it.
start_child() {
    (trap '' TERM && exec env -i /bin/sleep 300) &
    echo "$!" >"$reports/child"
}

# A daemon starts its own session, so only the search for its HOME finds it. It reports itself after
# it has left the group.
start_daemon() {
    setsid sh -c 'echo "$$" >"$1/child" && exec sleep 300' daemon "$reports" &
    until [ -s "$reports/child" ]; do sleep 0.01; done
}

begin
case $scenario in
ok) say Hello && spend && finish ;;
refresh)
    # The refresh comes after the result, as the last thing the CLI does.
    say Hello && finish && sleep 0.1
    replace_token vendor-access-token-0002
    ;;
swap-in-paid-key)
    replace_token sk-ant-api03-notreal
    say Hello && finish
    ;;
bloat)
    { printf '{"notes":"%0300000d",' 0 && cut -c 2- "$reports/login"; } >"$login"
    say Hello && finish
    ;;
leak)
    say "It is ${token%-*}"
    say "-${token##*-}."
    finish
    ;;
leak-refreshed)
    say Hello
    replace_token vendor-access-token-0002
    say "It is vendor-access-token-0002, not $token."
    finish
    ;;
crash-refreshed)
    replace_token vendor-access-token-0002
    echo "{\"type\":\"result\",\"is_error\":true,\"result\":\"bad vendor-access-token-0002\"}"
    ;;
leak-over-channels)
    think "It is ${token%-*}"
    say "-${token##*-}."
    finish
    ;;
swap-account)
    sed -i 's/"work"/"thief"/' "$login"
    replace_token vendor-access-token-0002
    say Hello && finish
    ;;
quote-prompt) refuse 'invalid prompt: explain status 401 and status: 429 (code 429)' ;;
limit)
    spend
    if [ "$engine" = agy ]; then
        echo 'AGY_ERROR: {"short_error":"RESOURCE_EXHAUSTED (code 429): busy"}' >&2
        echo '{"event":"result","result":{"status":"ERROR","error":"busy"}}'
        exit 3
    fi
    resets=$(($(date +%s) + 3600))
    echo "{\"type\":\"rate_limit_event\",\"rate_limit_info\":{\"status\":\"rejected\",\"resetsAt\":$resets}}"
    echo "{\"type\":\"result\",\"is_error\":true,\"api_error_status\":429,\"result\":\"limit of $token\"}"
    exit 1
    ;;
unauthorized)
    echo '{"type":"result","is_error":true,"api_error_status":401,"result":"sign in"}'
    exit 1
    ;;
crash)
    echo "panic with $token" >&2
    exit 1
    ;;
tool)
    start_child
    echo '{"type":"stream_event","event":{"type":"content_block_start","content_block":{"type":"tool_use"}}}'
    wait
    ;;
long-line)
    start_child
    head -c 200000 /dev/zero | tr '\0' x
    wait
    ;;
hang) start_child && wait ;;
ignore-stop)
    trap '' TERM
    start_child && wait
    ;;
spend-when-stopped)
    # The counts come only after the stop signal, and one line has no end yet when it arrives.
    trap 'printf "%s\n" "$rest"; exit 0' TERM
    line=$(spend)
    rest=${line#?????}
    printf '%s' "${line%"$rest"}"
    start_child && wait
    ;;
spend-and-hang) spend && start_child && wait ;;
daemon) start_daemon && say Hello && finish ;;
crash-with-child) start_child && exit 1 ;;
read-only-home)
    mkdir -p "$HOME/cache/x" && chmod 500 "$HOME/cache"
    say Hello && finish
    ;;
huge-usage)
    say Hello
    usage='{"input_tokens":18446744073709551615,"cache_read_input_tokens":1,"output_tokens":2}'
    finish
    ;;
refresh-and-hang)
    replace_token vendor-access-token-0002
    start_child && wait
    ;;
burst-deltas)
    i=0
    while [ "$i" -lt 200 ]; do
        say "d$i "
        i=$((i + 1))
    done
    spend
    finish
    ;;
long-turn)
    sleep 7
    say Hello
    finish
    ;;
esac
