import pandas as pd
import tldextract
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
import joblib
import os

# Step 1: Load dataset
dataset_path = r"datasets\dataset_phishing.csv"
df = pd.read_csv(dataset_path)

# Step 2: Feature extraction function
def extract_features(url):
    ext = tldextract.extract(url)
    domain = ext.domain
    subdomain = ext.subdomain
    
    features = [
        len(url),                   # total URL length
        url.count('-'),             # number of hyphens
        url.count('@'),             # presence of @
        len(domain),                # domain length
        len(subdomain),             # subdomain length
        url.count('?'),             # number of query parameters
        int(url.startswith('https')) # HTTPS or not (1 = yes, 0 = no)
    ]
    return features

# Step 3: Apply features to dataset
X = df['url'].apply(lambda u: extract_features(u)).tolist()
y = df['status'].tolist()

print("First 5 feature vectors:", X[:5])
print("First 5 labels:", y[:5])

# Step 4: Split into train/test sets
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Step 5: Train model
clf = LogisticRegression(max_iter=1000)
clf.fit(X_train, y_train)

# Step 6: Evaluate model
accuracy = clf.score(X_test, y_test)
print(f"✅ Model trained. Accuracy on test set: {accuracy:.2f}")

# Step 7: Save model to disk
os.makedirs("model", exist_ok=True)
joblib.dump(clf, "model/phishing_model.pkl")
print("✅ Model saved at model/phishing_model.pkl")
