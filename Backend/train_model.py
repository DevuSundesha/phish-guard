# train_model.py
import pandas as pd
import joblib
import re
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from urllib.parse import urlparse

def extract_features(url):
    parsed = urlparse(str(url))
    host = parsed.netloc.lower()
    path = parsed.path.lower()
    query = parsed.query.lower()
    full = url.lower()

    features = {}
    features['length'] = len(full)
    features['num_dots'] = host.count('.')
    features['has_at'] = 1 if '@' in url else 0
    features['has_ip'] = 1 if re.match(r'^\d+\.\d+\.\d+\.\d+', host) else 0
    features['has_https'] = 1 if full.startswith('https') else 0
    features['count_digits'] = sum(c.isdigit() for c in full)
    features['count_hyphen'] = full.count('-')
    features['susp_tld'] = 1 if host.endswith(('.xyz','.ru','.top','.club','.info','.work')) else 0
    features['long_path'] = 1 if len(path) > 20 else 0
    features['query_present'] = 1 if query else 0
    suspicious_tokens = ['login','verify','secure','update','account','webscr','confirm','bank','paypal','signin']
    features['susp_token'] = sum(1 for t in suspicious_tokens if t in full)
    return features

def prepare_df(df):
    X = []
    for u in df['url']:
        X.append(extract_features(u))
    X = pd.DataFrame(X)
    # ensure deterministic order
    X = X.reindex(sorted(X.columns), axis=1)
    return X

def main():
    df = pd.read_csv('sample_urls.csv')
    # support 'type' header too
    if 'label' not in df.columns and 'type' in df.columns:
        df['label'] = df['type']
    if 'label' not in df.columns:
        raise ValueError('CSV must contain a "label" column.')

    df['label'] = df['label'].astype(str).str.strip().str.lower()
    df['label_num'] = df['label'].apply(lambda x: 0 if x=='legit' else 1)

    X = prepare_df(df)
    y = df['label_num']
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    preds = model.predict(X_test)
    print('Classification report:\n', classification_report(y_test, preds))

    feature_names = list(X.columns)
    joblib.dump((model, feature_names), 'model.pkl')
    print('Saved model to model.pkl')

if __name__ == '__main__':
    main()
