import os
import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification

MODEL_DIR = "models/codebert-secret-detector"
BASE_MODEL = "microsoft/codebert-base"

DUMMY_INDICATORS = ("example", "dummy", "mock", "test", "sample", "placeholder", "your_", "changeme", "xxxx", "12345")

class SecretContextClassifier:
    def __init__(self):
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.is_finetuned = os.path.exists(MODEL_DIR)
        model_name = MODEL_DIR if self.is_finetuned else BASE_MODEL

        self.tokenizer = AutoTokenizer.from_pretrained(model_name)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_name, num_labels=2)
        self.model.to(self.device)
        self.model.eval()

    def predict(self, context_snippet: str, candidate: str, entropy: float) -> dict:
        """Evaluates code context using CodeBERT embeddings + heuristic calibration."""
        inputs = self.tokenizer(
            context_snippet,
            return_tensors="pt",
            truncation=True,
            max_length=256,
            padding=True
        ).to(self.device)

        with torch.no_grad():
            outputs = self.model(**inputs)
            probs = torch.softmax(outputs.logits, dim=-1).squeeze().tolist()

        if self.is_finetuned:
            leak_prob = probs[1]
        else:
            # Zero-shot context calibration before custom fine-tuning weights are loaded
            lower_ctx = context_snippet.lower()
            lower_cand = candidate.lower()
            base_score = probs[1]

            if any(word in lower_ctx or word in lower_cand for word in DUMMY_INDICATORS):
                leak_prob = max(0.08, base_score * 0.35)
            elif entropy >= 4.2 and any(k in lower_ctx for k in ("prod", "live", "secret", "aws", "stripe", "db_")):
                leak_prob = min(0.97, 0.72 + (entropy - 4.0) * 0.15)
            else:
                leak_prob = min(0.88, max(0.30, (entropy / 5.5) * 0.7 + base_score * 0.25))

        is_leak = leak_prob >= 0.55
        return {
            "is_real_leak": is_leak,
            "confidence": round(leak_prob * 100, 2),
            "verdict": "HIGH RISK LEAK" if is_leak else "SAFE / MOCK DATA"
        }