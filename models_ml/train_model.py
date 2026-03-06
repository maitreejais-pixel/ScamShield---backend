import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
import pickle

import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ==============================
# LOAD SMS DATASET
# ==============================
sms_path = os.path.join(BASE_DIR, "datasets", "sms_spam.csv")
sms_df = pd.read_csv(sms_path, encoding='latin-1')

# Keep only useful columns
sms_df = sms_df[['v1', 'v2']]
sms_df.columns = ['label', 'message']
sms_df['label'] = sms_df['label'].map({'ham': 0, 'spam': 1})

# ==============================
# LOAD PHISHING EMAIL DATASET
# ==============================
email_path = os.path.join(BASE_DIR, "datasets", "phishing_emails.csv")
email_df = pd.read_csv(email_path)
# Keep only needed columns
email_df = email_df[['body', 'label']]

# Rename columns to match SMS format
email_df.columns = ['message', 'label']

# Remove rows where message is empty
email_df = email_df.dropna(subset=['message'])

# Ensure label is numeric (only if needed)
if email_df['label'].dtype == 'object':
    email_df['label'] = email_df['label'].map({'legitimate': 0, 'phishing': 1})

# Convert label to numeric if needed (adjust if label already 0/1)
# If labels are strings like 'phishing'/'legitimate', use this:
# email_df['label'] = email_df['label'].map({'legitimate': 0, 'phishing': 1})



# Example assumption (change if needed after seeing print):
# email_df = email_df[['label', 'message']]

# If labels are text like 'phishing' and 'legitimate'
# email_df['label'] = email_df['label'].map({'legitimate': 0, 'phishing': 1})

# ==============================
# COMBINE BOTH DATASETS
# ==============================
df = pd.concat([sms_df, email_df], ignore_index=True)
# Remove any remaining invalid rows
df = df.dropna(subset=['message', 'label'])

X = df['message']
y = df['label']



# Split dataset
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Convert text to TF-IDF features
vectorizer = TfidfVectorizer(stop_words='english', max_features=5000)
X_train_tfidf = vectorizer.fit_transform(X_train)
X_test_tfidf = vectorizer.transform(X_test)

# Train classifier
clf = LogisticRegression()
clf.fit(X_train_tfidf, y_train)

# Evaluate
y_pred = clf.predict(X_test_tfidf)
print(classification_report(y_test, y_pred))

import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

model_path = os.path.join(BASE_DIR, "models_ml", "scam_model.pkl")
vectorizer_path = os.path.join(BASE_DIR, "models_ml", "vectorizer.pkl")

with open(model_path, "wb") as f:
    pickle.dump(clf, f)

with open(vectorizer_path, "wb") as f:
    pickle.dump(vectorizer, f)

print("Model and vectorizer saved successfully!")
