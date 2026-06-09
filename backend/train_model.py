import pandas as pd
import joblib

from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score

print("Loading Dataset...")

# Dataset Paths
train_path = "../dataset/NSL_KDD/KDDTrain+.txt"
test_path = "../dataset/NSL_KDD/KDDTest+.txt"

# Load Dataset
train_df = pd.read_csv(train_path, header=None)
test_df = pd.read_csv(test_path, header=None)

print("Training Shape:", train_df.shape)
print("Testing Shape:", test_df.shape)

# Convert Labels
# Normal = 0
# Attack = 1

train_df[41] = train_df[41].apply(
    lambda x: 0 if x == "normal" else 1
)

test_df[41] = test_df[41].apply(
    lambda x: 0 if x == "normal" else 1
)

print("Labels Converted Successfully!")

# Encode Categorical Features
categorical_columns = [1, 2, 3]

for col in categorical_columns:

    combined_values = pd.concat(
        [train_df[col], test_df[col]]
    )

    encoder = LabelEncoder()

    encoder.fit(combined_values)

    train_df[col] = encoder.transform(
        train_df[col]
    )

    test_df[col] = encoder.transform(
        test_df[col]
    )

print("Categorical Features Encoded!")

# Features and Target

X_train = train_df.drop(
    columns=[41, 42]
)

y_train = train_df[41]

X_test = test_df.drop(
    columns=[41, 42]
)

y_test = test_df[41]

print("Training Model...")

# Random Forest Model

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=20,
    random_state=42,
    n_jobs=-1
)

model.fit(
    X_train,
    y_train
)

print("Model Training Completed!")

# Predictions

predictions = model.predict(
    X_test
)

accuracy = accuracy_score(
    y_test,
    predictions
)

print("\n==============================")
print("MODEL ACCURACY")
print("==============================")
print(f"{accuracy * 100:.2f}%")

# Save Model

model_path = "../model/random_forest_ids.pkl"

joblib.dump(
    model,
    model_path
)

print("\n==============================")
print("MODEL SAVED SUCCESSFULLY")
print("==============================")
print(model_path)