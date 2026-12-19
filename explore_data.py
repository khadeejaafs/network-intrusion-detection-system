import pandas as pd
columns = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate", "label", "difficulty",
]
train = pd.read_csv("data/KDDTrain+.txt", header=None, names=columns)
print(train.shape)
print(train.head())
print(train["label"].value_counts())
# New column: 0 = normal, 1 = attack (any kind)
train["is_attack"] = (train["label"] != "normal").astype(int)
print(train["is_attack"].value_counts())

# FIX 1: in 1999 almost nobody used HTTPS, so every "http_443" row in NSL-KDD is an attack.
# Today almost ALL web traffic is HTTPS, so we treat HTTPS as normal web traffic ("http").
train["service"] = train["service"].replace("http_443", "http")

# Clues (features) the model will learn from - only ones my sniffer can measure
# FIX 2: src_bytes / dst_bytes removed - the tree memorised exact sizes (e.g. "1500 bytes = attack")
# that don't match modern traffic, which caused false alarms on the live network.
features = ["protocol_type", "service", "flag",
            "count", "srv_count", "serror_rate"]

X = train[features]       # X = the clues
y = train["is_attack"]    # y = the answer (0 normal, 1 attack)

print(X.head())
from sklearn.preprocessing import OrdinalEncoder

text_columns = ["protocol_type", "service", "flag"]   # the columns with words

encoder = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
X = X.copy()                                              # make our own copy of X to change
X[text_columns] = encoder.fit_transform(X[text_columns])  # learn the codes, then swap words for numbers

print(X.head())
from sklearn.model_selection import train_test_split

# 80% to study, 20% kept hidden for the exam
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

print("study rows:", len(X_train))
print("exam rows:", len(X_test))
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import accuracy_score

# FIX 3: max_depth=6 = at most 6 questions per decision. A small tree learns the big
# patterns (many failed knocks = attack) instead of memorising tiny details (overfitting).
model = DecisionTreeClassifier(max_depth=6, random_state=42)   # an empty model, not trained yet
model.fit(X_train, y_train)                       # STUDY: learn from clues + answers

predictions = model.predict(X_test)               # EXAM: guess the answers for unseen rows
print("accuracy:", accuracy_score(y_test, predictions))

# HARDER EXAM: KDDTest+ has attack types the model never saw while studying
test = pd.read_csv("data/KDDTest+.txt", header=None, names=columns)
test["is_attack"] = (test["label"] != "normal").astype(int)
test["service"] = test["service"].replace("http_443", "http")
X_hard = test[features].copy()
X_hard[text_columns] = encoder.transform(X_hard[text_columns])   # same codes as training
print("accuracy on KDDTest+ (harder):", accuracy_score(test["is_attack"], model.predict(X_hard)))
import joblib

joblib.dump(model, "ids_model.pkl")      # save the trained model to a file
joblib.dump(encoder, "encoder.pkl")      # save the word->number codes too
print("model saved!")
