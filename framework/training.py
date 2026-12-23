"""Reproducible flow classification experiments; metadata never enters the model."""
import hashlib
import json
import platform
import time
from pathlib import Path

import numpy as np
import pandas as pd
import psutil
from imblearn.over_sampling import SMOTE
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import average_precision_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

SEED = 42
THREADS = 2

def write_json(path, value):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False), encoding="utf8")

def clean_label(series):
    return series.astype(str).str.strip().str.replace(r"[^A-Za-z0-9 _/-]", "-", regex=True).str.replace(r"\s+", " ", regex=True)

def prepare(root, benign_cap=150000, attack_cap=15000):
    root = Path(root)
    reservoir = {}
    full_counts = {}
    file_counts = {}
    rng = np.random.default_rng(SEED)
    feature_names = None
    for path in sorted((root / "data/raw").glob("*.csv")):
        count = 0
        for frame in pd.read_csv(path, chunksize=40000, encoding="utf-8", encoding_errors="replace", low_memory=False):
            frame.columns = frame.columns.str.strip()
            labels = clean_label(frame.pop("Label"))
            # The original CSV repeats Fwd Header Length. No IP, timestamp or label is a feature.
            names = [name for name in frame.columns if not name.endswith(".1") and name not in {"Flow ID", "Source IP", "Destination IP", "Timestamp", "Source Port"}]
            if feature_names is None:
                feature_names = names
            if names != feature_names:
                raise ValueError("Feature order differs between source files")
            numeric = frame[names].apply(pd.to_numeric, errors="coerce").astype("float32")
            numeric = numeric.replace([np.inf, -np.inf], np.nan)
            numeric["_label"] = labels
            numeric["_source"] = path.name
            numeric["_row"] = np.arange(count, count + len(frame))
            numeric["_priority"] = rng.random(len(frame))
            count += len(frame)
            for label, group in numeric.groupby("_label", sort=True):
                full_counts[label] = full_counts.get(label, 0) + len(group)
                cap = benign_cap if label.upper() == "BENIGN" else attack_cap
                previous = reservoir.get(label)
                combined = group if previous is None else pd.concat([previous, group], ignore_index=True)
                reservoir[label] = combined.nsmallest(cap, "_priority")
        file_counts[path.name] = count
        print("Read", path.name, count, "rows", flush=True)
    if not reservoir:
        raise RuntimeError("No CSV files: run download first")
    data = pd.concat(list(reservoir.values()), ignore_index=True).drop(columns="_priority")
    before = len(data)
    fingerprints = pd.util.hash_pandas_object(data[feature_names], index=False)
    data["_hash"] = fingerprints.astype(str)
    # Contradictory duplicate feature vectors cannot be split or assigned arbitrarily.
    conflicts = data.groupby("_hash")["_label"].nunique()
    conflicting = set(conflicts[conflicts > 1].index)
    removed_conflicts = int(data["_hash"].isin(conflicting).sum())
    data = data[~data["_hash"].isin(conflicting)].drop_duplicates("_hash").reset_index(drop=True)
    data["_target"] = (data["_label"].str.upper() != "BENIGN").astype("int8")
    output = root / "data/processed"
    output.mkdir(parents=True, exist_ok=True)
    data.to_pickle(output / "sample.pkl")  # Local generated data only; never load a third-party pickle.
    report = {"seed":SEED,"original_rows":sum(file_counts.values()),"files":file_counts,"original_labels":full_counts,
              "sampling":"uniform random priority reservoir within each label; altered evaluation prevalence",
              "caps":{"BENIGN":benign_cap,"each_attack_label":attack_cap},"before_dedup":before,
              "contradictory_rows_removed":removed_conflicts,"duplicates_removed":before-len(data)-removed_conflicts,
              "sample_rows":len(data),"sample_labels":data["_label"].value_counts().to_dict(),"feature_names":feature_names,
              "limits":["No connection identifiers or timestamps in this CSV release: session independence is unproven", "Exact-vector deduplication does not eliminate correlated or near-duplicate flows", "Dataset mirror hashes verify downloaded mirror bytes, not equivalence to UNB original"]}
    write_json(root / "reports/dataset.json", report)
    return data, feature_names

def primary_split(data):
    indices = np.arange(len(data))
    train, remaining = train_test_split(indices, test_size=0.4, stratify=data["_target"], random_state=SEED)
    validation, test = train_test_split(remaining, test_size=0.5, stratify=data.iloc[remaining]["_target"], random_state=SEED)
    return train, validation, test

def metrics(y, probability, threshold):
    predicted = (probability >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel()
    p, r, f, _ = precision_recall_fscore_support(y, predicted, average="binary", zero_division=0)
    draws = np.random.default_rng(SEED).multinomial(len(y), np.array([tn, fp, fn, tp]) / len(y), size=2000)
    bootstrap_f1 = 2 * draws[:, 3] / np.maximum(1, 2 * draws[:, 3] + draws[:, 1] + draws[:, 2])
    return {"n":len(y),"threshold":float(threshold),"tn":int(tn),"fp":int(fp),"fn":int(fn),"tp":int(tp),
            "precision":float(p),"recall":float(r),"f1":float(f),"fpr":float(fp / max(1, fp + tn)),
            "average_precision":float(average_precision_score(y, probability)),
            "roc_auc":float(roc_auc_score(y, probability)),"f1_bootstrap_95":np.quantile(bootstrap_f1, [.025, .975]).tolist()}

def choose_threshold(y, probability):
    candidates = [(metrics_fast(y, probability, t), t) for t in np.linspace(.05, .95, 91)]
    return max(candidates, key=lambda x:(x[0][0], -x[0][1], x[1]))[1]

def metrics_fast(y, probability, threshold):
    predicted = probability >= threshold
    tp = np.sum((y == 1) & predicted)
    fp = np.sum((y == 0) & predicted)
    fn = np.sum((y == 1) & ~predicted)
    return 2 * tp / max(1, 2 * tp + fp + fn), int(fp)

def build_preprocessor(train, names, target):
    imputer_all = SimpleImputer(strategy="median", keep_empty_features=True)
    clean = imputer_all.fit_transform(train[names])
    selector = ExtraTreesClassifier(n_estimators=64, max_depth=16, n_jobs=THREADS, class_weight="balanced", random_state=SEED)
    selector.fit(clean, target)
    variance = np.var(clean, axis=0)
    ranked = np.argsort(selector.feature_importances_)[::-1]
    selected = [i for i in ranked if variance[i] > 0][:25]
    names = [names[i] for i in selected]
    imputer = SimpleImputer(strategy="median", keep_empty_features=True)
    clean = imputer.fit_transform(train[names])
    scaler = StandardScaler().fit(clean)
    return names, imputer, scaler, {name:float(selector.feature_importances_[i]) for name,i in zip(names,selected)}

def run_protocol(root, data, all_names, split, name, models):
    root = Path(root)
    train_idx, validation_idx, test_idx = split
    sets = [data.iloc[index] for index in split]
    fingerprints = [set(frame["_hash"]) for frame in sets]
    if any(fingerprints[a] & fingerprints[b] for a,b in [(0,1),(0,2),(1,2)]):
        raise RuntimeError("Feature-vector leakage across partitions")
    ytrain, yvalidation, ytest = [frame["_target"].to_numpy() for frame in sets]
    names, imputer, scaler, importance = build_preprocessor(sets[0], all_names, ytrain)
    xs = [scaler.transform(imputer.transform(frame[names])).astype("float32") for frame in sets]
    report = {"protocol":name,"seed":SEED,"partition_sizes":[len(frame) for frame in sets],"feature_overlap_count":0,
              "selected_features":names,"feature_importance":importance,
              "partition_sources":[frame["_source"].value_counts().to_dict() for frame in sets],
              "partition_labels":[frame["_label"].value_counts().to_dict() for frame in sets],"models":{}}
    outdir = root / "reports" / name
    outdir.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(outdir / "partitions.npz", train=train_idx, validation=validation_idx, test=test_idx)
    for kind in models:
        started = time.perf_counter()
        if kind == "random_forest":
            xtrain, fit_y = xs[0], ytrain
            model = RandomForestClassifier(n_estimators=100,max_depth=18,n_jobs=THREADS,class_weight="balanced_subsample",random_state=SEED)
        else:
            xtrain, fit_y = SMOTE(random_state=SEED, k_neighbors=5).fit_resample(xs[0], ytrain)
            model = XGBClassifier(n_estimators=160,max_depth=5,learning_rate=.08,subsample=.9,colsample_bytree=.9,
                                  tree_method="hist",n_jobs=THREADS,random_state=SEED,eval_metric="logloss",scale_pos_weight=1.0)
        model.fit(xtrain, fit_y)
        elapsed = time.perf_counter() - started
        pv = model.predict_proba(xs[1])[:,1]
        threshold = choose_threshold(yvalidation, pv)
        started = time.perf_counter()
        pt = model.predict_proba(xs[2])[:,1]
        batch_seconds = time.perf_counter()-started
        result = {"validation":metrics(yvalidation,pv,threshold),"test":metrics(ytest,pt,threshold),
                  "training_seconds":elapsed,"training_rows_after_resampling":len(fit_y),
                  "test_batch_seconds":batch_seconds,"test_rows_per_second":len(ytest)/max(batch_seconds,1e-9),
                  "rss_mb_after_fit":psutil.Process().memory_info().rss/(1024**2),"per_attack_recall":{}}
        for label in sorted(sets[2]["_label"].unique()):
            mask = sets[2]["_label"].to_numpy() == label
            result["per_attack_recall"][label] = {"n":int(mask.sum()),"positive_prediction_rate":float(np.mean(pt[mask]>=threshold))}
        pd.DataFrame({"source":sets[2]["_source"].to_numpy(),"row":sets[2]["_row"].to_numpy(),"label":sets[2]["_label"].to_numpy(),"truth":ytest,"score":pt,"predicted":(pt>=threshold).astype(int)}).to_csv(outdir/(kind+"_predictions.csv"),index=False)
        report["models"][kind] = result
        if kind == "xgboost_smote":
            modeldir = root / "models" / name
            modeldir.mkdir(parents=True,exist_ok=True)
            model.save_model(modeldir / "model.json")
            schema = {"protocol":name,"features":names,"medians":imputer.statistics_.tolist(),"mean":scaler.mean_.tolist(),"scale":scaler.scale_.tolist(),"threshold":float(threshold),"probability_is_calibrated":False,"classes":["BENIGN","ATTACK"],"seed":SEED}
            schema["model_sha256"] = hashlib.sha256((modeldir/"model.json").read_bytes()).hexdigest()
            write_json(modeldir/"schema.json", schema)
        print(name,kind,"test F1",round(result["test"]["f1"],5),flush=True)
        write_json(outdir / "metrics.json",report)
    return report

def train(root):
    root = Path(root)
    data = pd.read_pickle(root/"data/processed/sample.pkl")
    names = json.loads((root/"reports/dataset.json").read_text(encoding="utf8"))["feature_names"]
    primary = run_protocol(root,data,names,primary_split(data),"sampled_stratified",["random_forest","xgboost_smote"])
    earlier = data.index[data["_source"].str.startswith(("Monday","Tuesday","Wednesday"))].to_numpy()
    later = data.index[data["_source"].str.startswith(("Thursday","Friday"))].to_numpy()
    early_train, early_validation = train_test_split(earlier,test_size=.25,stratify=data.loc[earlier,"_target"],random_state=SEED)
    transfer = run_protocol(root,data,names,(early_train,early_validation,later),"heldout_days",["xgboost_smote"])
    versions = {}
    from importlib.metadata import version
    for package in ["numpy","pandas","scikit-learn","xgboost","imbalanced-learn","matplotlib","psutil"]:
        versions[package]=version(package)
    write_json(root/"reports/environment.json",{"python":platform.python_version(),"platform":platform.platform(),"cpu_threads":psutil.cpu_count(),"training_threads":THREADS,"ram_gb":psutil.virtual_memory().total/1024**3,"versions":versions})
    plot_reports(root,primary,transfer)
    return primary,transfer

def plot_reports(root,primary,transfer):
    import os
    os.environ.setdefault("MPLCONFIGDIR",str(Path(root)/"runtime/matplotlib"))
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import ConfusionMatrixDisplay, PrecisionRecallDisplay
    plt.rcParams.update({"font.family":"DejaVu Sans","font.size":11,"figure.dpi":160})
    chartdir = Path(root)/"reports/figures"
    chartdir.mkdir(parents=True,exist_ok=True)
    for report in [primary,transfer]:
        name=report["protocol"]
        result=report["models"]["xgboost_smote"]["test"]
        fig,ax=plt.subplots(figsize=(6,4))
        ConfusionMatrixDisplay(np.array([[result["tn"],result["fp"]],[result["fn"],result["tp"]]]),display_labels=["BENIGN","ATTACK"]).plot(ax=ax,colorbar=False,cmap="Blues",values_format="d")
        ax.set_title("XGBoost + SMOTE | "+name)
        fig.tight_layout();fig.savefig(chartdir/(name+"_confusion.png"));plt.close(fig)
    fig,ax=plt.subplots(figsize=(7,4))
    model_names = {"random_forest": "Random Forest", "xgboost_smote": "XGBoost + SMOTE"}
    labels=list(primary["models"])
    values=[primary["models"][k]["test"]["f1"] for k in labels]
    ax.bar([model_names[k] for k in labels],values,color=["#607d8b","#274e70"])
    ax.set(ylim=(0,1.08),ylabel="Test F1",title="CICIDS2017 model comparison")
    for i,v in enumerate(values):ax.text(i,v+.015,f"{v:.4f}",ha="center")
    fig.tight_layout();fig.savefig(chartdir/"model_comparison.png");plt.close(fig)
    fig,ax=plt.subplots(figsize=(7,5))
    for kind in labels:
        prediction=pd.read_csv(Path(root)/"reports/sampled_stratified"/(kind+"_predictions.csv"))
        PrecisionRecallDisplay.from_predictions(prediction.truth,prediction.score,name=model_names[kind],ax=ax)
    ax.set_title("Precision recall curves | test split")
    fig.tight_layout();fig.savefig(chartdir/"precision_recall.png");plt.close(fig)
