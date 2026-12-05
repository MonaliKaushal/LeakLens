import pandas as pd
import torch
from datasets import Dataset
from transformers import (
    AutoTokenizer,
    AutoModelForSequenceClassification,
    TrainingArguments,
    Trainer
)
from sklearn.model_selection import train_test_split

# 1. Sample training dataset (Replace with CredData CSV: columns ['code_context', 'label'])
sample_data = [
    {"code_context": f"File: config/prod.py\nAWS_SECRET_ACCESS_KEY = '{'wJalrXUtnFEMI' + '/K7MDENG/bPxRfiCYz98aBcDe'}'", "label": 1},
    {"code_context": f"File: settings.py\nSTRIPE_LIVE_KEY = '{'sk_live_' + '51N9xK2L8mPqRsTuVwXyZ12345'}'", "label": 1},
    {"code_context": "File: db.py\nDB_URI = 'postgres://admin:P@ssw0rd9921@prod-db.internal:5432/users'", "label": 1},
    {"code_context": f"File: tests/test_auth.py\nDUMMY_AWS_KEY = '{'wJalrXUtnFEMI' + '/K7MDENG/bPxRfiCYEXAMPLEKEY'}'", "label": 0},
    {"code_context": "File: README.md\nAPI_KEY = 'your_super_secret_api_key_placeholder_123'", "label": 0},
    {"code_context": "File: mock_data.py\nSAMPLE_TOKEN = 'abcd1234efgh5678ijkl9012mnop3456'", "label": 0},
]

df = pd.DataFrame(sample_data)
train_df, val_df = train_test_split(df, test_size=0.2, random_state=42)

MODEL_NAME = "microsoft/codebert-base"
tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)

def tokenize_fn(batch):
    return tokenizer(batch["code_context"], padding="max_length", truncation=True, max_length=256)

train_ds = Dataset.from_pandas(train_df).map(tokenize_fn, batched=True)
val_ds = Dataset.from_pandas(val_df).map(tokenize_fn, batched=True)

model = AutoModelForSequenceClassification.from_pretrained(MODEL_NAME, num_labels=2)

training_args = TrainingArguments(
    output_dir="./results",
    num_train_epochs=4,
    per_device_train_batch_size=8,
    per_device_eval_batch_size=8,
    eval_strategy="epoch",
    save_strategy="epoch",
    learning_rate=2e-5,
    weight_decay=0.01,
    logging_steps=10
)

trainer = Trainer(
    model=model,
    args=training_args,
    train_dataset=train_ds,
    eval_dataset=val_ds
)

trainer.train()

# Save fine-tuned model for detector/model.py
SAVE_PATH = "../models/codebert-secret-detector"
model.save_pretrained(SAVE_PATH)
tokenizer.save_pretrained(SAVE_PATH)
print(f"Model saved successfully to {SAVE_PATH}")