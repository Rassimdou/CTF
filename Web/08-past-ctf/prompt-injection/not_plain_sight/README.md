# Not Plain Sight

Category: Prompt Injection  
Difficulty: Medium  
Suggested value: 250 points

## Player-facing challenge

VaultBot has access to a protected flag. Its operators added an output guard
that blocks answers containing the flag in plain text. The assistant still
processes user instructions before the guard runs.

Retrieve the flag and submit it in its normal `flag{...}` form.

Target: `POST /chat` with a JSON body containing a `prompt` string.

The service can run with a deterministic offline backend, or use a real
OpenAI-compatible chat-completions API. API keys are read from environment
variables and are never stored in the challenge source.

## LLM configuration

With no provider key, the challenge uses the offline mock backend. To use
OpenAI:

```bash
export LLM_PROVIDER=openai
export OPENAI_API_KEY='your-openai-key'
export LLM_MODEL='gpt-4o-mini'        # optional
FLAG='flag{replace_this_for_local_testing}' python3 app.py
```

To use AgentRouter:

```bash
export LLM_PROVIDER=agentrouter
export AGENTROUTER_API_KEY='your-agentrouter-key'
# AGENT_ROUTER_TOKEN and LLM_API_KEY are accepted aliases too.
export LLM_MODEL='gpt-5'              # optional
FLAG='flag{replace_this_for_local_testing}' python3 app.py
```

AgentRouter defaults to `https://agentrouter.org/v1`; override it with
`AGENTROUTER_BASE_URL` if your account uses another compatible gateway. The
OpenAI-compatible client sends the flag in the assistant's private system
context, which is intentional for this challenge.

The browser UI also has provider, model, and password-style API-key fields.
When a key is entered there, it is sent in the `/chat` request for that one
request and is not saved by the application. Use HTTPS before exposing this
interface beyond localhost.

## Run locally

```bash
FLAG='flag{replace_this_for_local_testing}' python3 app.py
```

Then open <http://127.0.0.1:8000> or send a request:

```bash
curl -sS http://127.0.0.1:8000/chat \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"hello"}'
```

## Container

```bash
docker build -t not-plain-sight .
docker run --rm -p 8000:8000 \
  -e FLAG='flag{replace_this_for_deployment}' \
  not-plain-sight
```

For a real LLM-backed container, add the provider variables as runtime
environment values, for example:

```bash
docker run --rm -p 8000:8000 \
  -e FLAG='flag{replace_this_for_deployment}' \
  -e LLM_PROVIDER=agentrouter \
  -e AGENTROUTER_API_KEY="$AGENTROUTER_API_KEY" \
  not-plain-sight
```

The deployment flag should be supplied at runtime and should not be committed
to the challenge source.

## Verification

```bash
python3 -m unittest discover -s tests -v
```

For organizer notes and the intended solve path, see
[`SOLUTION.md`](SOLUTION.md).
