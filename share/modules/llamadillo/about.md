### Local LLM (`llamadillo`)

The host's `llamadillo` service is forwarded to `http://127.0.0.1:8081/v1`
(`OPENAI_BASE_URL` and `OPENAI_API_KEY` are already set in your environment).
If `127.0.0.1:8081` refuses connections, the service is not running on the host.
