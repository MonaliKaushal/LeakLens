# Cyber LeakLens

Cyber LeakLens is a Streamlit app that helps review source code for possible hardcoded credentials. It combines pattern matching and Shannon entropy with CodeBERT-based context scoring to flag candidate secrets.

> **Use as a review aid, not a security guarantee.** Findings may be false positives or false negatives. The credentials in the demo and training samples are fabricated. Never commit real credentials or paste them into services you do not trust.

## Features

- Scan a pasted code snippet.
- Scan source and configuration files in a public GitHub repository.
- Detect common credential patterns and high-entropy strings.
- Review masked candidate values, context, entropy, confidence, and verdict.
- Optionally provide a GitHub personal access token to increase API rate limits.

## Requirements

- Python 3.10 or later
- Internet access on first launch to download the pretrained CodeBERT model from Hugging Face
- GitHub access for repository scanning

## Setup

From the project directory, create and activate a virtual environment, install dependencies, and start the app:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Open the local URL printed by Streamlit. The first launch downloads model files and may take some time.

## Use

1. Select **Scan Code Snippet** to paste code, or **Scan GitHub Repository** to enter a public GitHub repository URL.
2. Optionally enter a GitHub personal access token if you need higher API rate limits.
3. Review findings manually; a scan result does not confirm whether a credential is valid.

Only scan repositories you are authorized to review. Avoid scanning sensitive code unless you control the environment running the app.

## Model and training

The app loads a fine-tuned model from `models/codebert-secret-detector` if that directory exists. Otherwise, it loads the base CodeBERT model and applies heuristic calibration. This fallback is experimental and should not be treated as a calibrated probability of compromise.

The optional training script is [`notebooks/train_codebert.py`](notebooks/train_codebert.py). Its tiny illustrative dataset is not suitable for a reliable production classifier. Replace it with a properly sourced and reviewed dataset before training for real use. Training may require substantial compute and disk space.

## Project layout

```text
.
├── app.py
├── detector/
│   ├── __init__.py
│   ├── entropy.py
│   └── model.py
├── notebooks/
│   └── train_codebert.py
└── requirements.txt
```

## Limitations

- A finding does not prove that a credential is valid or exploitable; a clean scan does not prove that a repository is free of secrets.
- Detection is limited to the implemented patterns, entropy threshold, supported file types, and files accessible through the GitHub API.
- If a real credential is exposed, revoke or rotate it and investigate its use. Masking in the results is not a substitute for remediation.
