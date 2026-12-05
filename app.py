import streamlit as st
import pandas as pd
from github import Github
from detector.entropy import extract_candidates
from detector.model import SecretContextClassifier

st.set_page_config(page_title="LeakLens | Context-Aware Secret Scanner", page_icon="🔐", layout="wide")

@st.cache_resource
def load_classifier():
    return SecretContextClassifier()

classifier = load_classifier()

st.title("🔐 LeakLens: Context-Aware Secret & Credential Leak Scanner")
st.markdown("Detects hardcoded API keys, tokens, and credentials in source code using **Shannon Entropy + CodeBERT** context classification.")

tab1, tab2 = st.tabs(["📄 Scan Code Snippet", "🐙 Scan GitHub Repository"])

def run_scan(files_dict: dict):
    all_results = []
    for file_path, content in files_dict.items():
        candidates = extract_candidates(content, file_path=file_path)
        for item in candidates:
            prediction = classifier.predict(
                context_snippet=item["context"],
                candidate=item["candidate"],
                entropy=item["entropy"]
            )
            all_results.append({
                "File": item["file"],
                "Line": item["line_number"],
                "Pattern Type": item["type"],
                "Masked Secret": item["candidate"][:6] + "****" + item["candidate"][-4:],
                "Entropy": item["entropy"],
                "AI Confidence (%)": prediction["confidence"],
                "Verdict": prediction["verdict"],
                "Context": item["context"]
            })
    return all_results

with tab1:
    sample_code = f"""# Production configuration
AWS_ACCESS_KEY_ID = "{'AKIA' + 'IOSFODNN7REALKEY'}"
STRIPE_LIVE_SECRET = "{'sk_live_' + '51N9xK2L8mPqRsTuVwXyZ98765'}"

# Unit test mock credentials (should be ignored as safe)
TEST_API_KEY = "{'sk_live_' + '000000000000000000000000'}"
DUMMY_TOKEN = "example_placeholder_token_123456"
"""
    code_input = st.text_area("Paste source code to scan:", value=sample_code, height=220)
    if st.button("Scan Snippet", type="primary"):
        results = run_scan({"input_snippet.py": code_input})
        if not results:
            st.success("No suspicious high-entropy strings or patterns detected.")
        else:
            df = pd.DataFrame(results)
            st.dataframe(df.drop(columns=["Context"]), use_container_width=True)
            for res in results:
                if res["Verdict"] == "HIGH RISK LEAK":
                    st.error(f"**{res['Verdict']}** in `{res['File']}` (Line {res['Line']}) — Confidence: {res['AI Confidence (%)']}%")
                    st.code(res["Context"], language="python")
                    st.info("Remediation: Revoke this credential immediately in your provider dashboard and load it via `os.getenv()` instead.")

with tab2:
    repo_url = st.text_input("Public GitHub Repository URL (e.g., https://github.com/username/repo):")
    gh_token = st.text_input("Optional GitHub Personal Access Token (avoids API rate limits):", type="password")

    if st.button("Scan GitHub Repository", type="primary"):
        if not repo_url or "github.com/" not in repo_url:
            st.warning("Please enter a valid GitHub repository URL.")
        else:
            try:
                repo_name = repo_url.rstrip("/").split("github.com/")[-1].replace(".git", "")
                g = Github(gh_token) if gh_token else Github()
                repo = g.get_repo(repo_name)
                contents = repo.get_contents("")
                files_to_scan = {}

                with st.spinner(f"Fetching files from {repo_name}..."):
                    while contents:
                        file_content = contents.pop(0)
                        if file_content.type == "dir":
                            contents.extend(repo.get_contents(file_content.path))
                        elif file_content.path.endswith((".py", ".js", ".ts", ".env", ".json", ".yml", ".yaml", ".java", ".go")):
                            if file_content.size < 200_000:
                                files_to_scan[file_content.path] = file_content.decoded_content.decode("utf-8", errors="ignore")

                st.write(f"Scanned **{len(files_to_scan)}** source/config files.")
                results = run_scan(files_to_scan)
                if not results:
                    st.success("Clean repository! No credential leaks detected.")
                else:
                    df = pd.DataFrame(results)
                    st.dataframe(df.drop(columns=["Context"]), use_container_width=True)
            except Exception as e:
                st.error(f"Error scanning repository: {e}")