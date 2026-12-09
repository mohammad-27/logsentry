# LogSentry demo

This run analyzes five entries from the class SSH dataset and uses Qwen3.5 to draft a Sigma rule. It produced three suspicious findings, one benign finding, and one malicious finding.

## Run the tool

Follow the endpoint and environment variable setup in [README.md](README.md). The demonstration uses the focused [SSH dataset](demo_ssh_auth_log.txt).

```bash
python logtriage.py --help
python logtriage.py --input demo_ssh_auth_log.txt --output results.csv --json results.json --rule sigma --rule-out rule.txt --limit 5 --max-workers 2
```

![Captured output from the completed live Qwen run](https://raw.githubusercontent.com/mohammad-27/logsentry/f20e74606e038dd85ed67c989f4080e354ea071d/demo-live.png)

The [CSV](results.csv) and [JSON](results.json) contain the five classifications.

## Review the Sigma rule

```bash
cat rule.txt
```

![Captured output showing the generated Sigma rule](https://raw.githubusercontent.com/mohammad-27/logsentry/f20e74606e038dd85ed67c989f4080e354ea071d/demo-sigma.png)

[View the complete generated rule](rule.txt). Its SSH selection matches failed and invalid-user logins, while a separate selection matches shadow-file access. A single SSH failure can have benign causes. In a deployment, I would test the rule on labeled data and evaluate whether repeated failures improve precision.

## Verify the code

```bash
python -m pytest
semgrep scan --config auto logtriage.py
```

All five tests passed and Semgrep reported zero findings.

![Captured Semgrep scan summary](demo-semgrep.png)
