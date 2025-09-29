import pandas as pd

# Absolute path to your CSV
dataset_path = r"C:\CY-BRO\APP\datasets\dataset_phishing.csv"

# Load CSV into DataFrame
df = pd.read_csv(dataset_path)

# Show first 5 rows
print(df.head())
