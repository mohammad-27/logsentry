# LogSentry

LogSentry is a Python CLI for security log triage. It uses Qwen Coder or another OpenAI-compatible model to classify entries as benign, suspicious, or malicious, with a severity from 1 to 5 and a short explanation. It runs requests in parallel, exports CSV and JSON, and can draft a Sigma rule from suspicious and malicious findings.

## Install

Use Python 3.12, which is also the version used by GitHub Actions.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows PowerShell, activate the environment with `.\.venv\Scripts\Activate.ps1`.

## Configure

Set `QWEN_BASE_URL` to your OpenAI-compatible endpoint, including its API path, and set `QWEN_API_KEY` in the current shell. On macOS, Linux, or the course Jupyter terminal, these commands prompt for the two values. The key prompt hides what you type.

```sh
export QWEN_BASE_URL="$(python -c 'import sys; print("Model endpoint: ", end="", file=sys.stderr, flush=True); print(input())')"
export QWEN_API_KEY="$(python -c 'from getpass import getpass; print(getpass("Qwen API key: "))')"
```

On PowerShell, use `$env:QWEN_BASE_URL` and `$env:QWEN_API_KEY` for the current session. Use `--model` to select a specific model ID if the server hosts multiple models.

## Run

```sh
python logtriage.py --help
python logtriage.py --input ssh_auth_log.txt --output results.csv --json results.json --rule sigma --rule-out rule.txt --limit 25
```

`ssh_auth_log.txt` contains the 25 synthetic entries preserved in the Lab 6 results. The CLI prints label counts and saves the input line, label, severity, and reason for each entry. `UNKNOWN` with severity `0` means the request or response could not be classified. An entirely unknown batch exits with a failure status after writing the results. The original notebooks and Lab 6 outputs are available in the repository history.

## Test

```sh
python -m pytest
semgrep scan --config auto logtriage.py
```

The tests use a fake model and run offline. GitHub Actions runs pytest and the Semgrep scan on pushes and pull requests.

## Security

LogSentry sends log entries to the configured model endpoint. Use a dataset you are authorized to share with that endpoint. The prompts mark log data as untrusted, and the classifier validates model responses. Review a drafted detection rule and test it against representative logs before using it operationally.

## Demo and license

See [DEMO.md](DEMO.md) for the walkthrough and [LICENSE](LICENSE) for the MIT license.

The focused demo uses five entries selected from the course dataset, including failed SSH authentications and a privileged file access event. For Qwen3.5, the client requests direct responses using the model’s chat template setting.
