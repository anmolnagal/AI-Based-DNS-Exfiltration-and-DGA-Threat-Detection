# AI-Based DNS Exfiltration and DGA Threat Analysis and Classification

> **Capstone Project — AI in Cyber Security (120 Marks)**  
> **Student Name:** Anmol Nagal  
> **Roll No:** 2301730283  
> **Degree & Branch:** B.Tech – Computer Science and Engineering (AI/ML)  
> **Section:** Section E  
> **Subject:** AI in Cyber Security  

---

## 📌 Executive Summary

Modern cyber adversaries routinely abuse the Domain Name System (DNS, UDP/TCP port 53) to evade perimeter firewalls, bypass intrusion detection systems (IDS), and establish covert channels. This project implements an autonomous, explainable, and adversarially robust machine learning system designed to detect and neutralize two high-impact cyber threat vectors:

1. **DNS Data Exfiltration (DNS Tunneling):** Covert outbound data leakage where sensitive enterprise secrets (credentials, PII, intellectual property) are chunked, encoded (hex/Base64), and embedded inside DNS subdomain queries (`[encoded_data].c2-server.xyz`).
2. **Domain Generation Algorithm (DGA) Botnets:** Algorithmic pseudo-random domains generated dynamically by malware (e.g., Conficker, CryptoLocker, Suppobox) for agile Command-and-Control (C2) rendezvous, rendering static domain blocklists ineffective.

---

## 🎯 Capstone Core Problem Solved (120 Marks Coverage)

* **Attack Type & Detection Strategy:** Real-time multi-tiered inspection pipeline (sub-millisecond lexical screening via Random Forest + contextual deep neural analysis via Multi-Layer Perceptron).
* **Feature Engineering:** 14 discriminative features spanning Information Theory (Shannon entropy), linguistics (vowel/consonant ratios), encoding (hex/digit density), and network flow metadata (payload bytes, Fast-Flux TTL).
* **Adversarial Resilience:** Simulated dictionary-blended evasion attacks (Suppobox style) that bypass naive entropy thresholds (dropping baseline accuracy from 100% to 0.00%), and implemented **Adversarial Retraining** to restore 100% defensive resilience.
* **Explainable AI (XAI):** Deployed TreeSHAP global feature importance and engineered an automated translation pipeline converting complex model attributions into an intuitive **Executive Incident Risk Card** for non-technical stakeholders.
* **Ethics & Privacy:** Addressed workplace surveillance risks and GDPR Article 5 compliance through salted IP pseudonymization, Role-Based Access Control (RBAC), and Human-in-the-Loop decision verification.

---

## 📊 Benchmark Performance Summary

All models were evaluated on 3,000 strictly quarantined, held-out test records:

| Model Architecture | Accuracy | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest (120 Trees)** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** |
| **Baseline MLP ([64, 32])** | **99.83%** | **99.87%** | **99.80%** | **99.83%** | **99.998%** | **99.998%** |
| **Tuned Neural Net ([64, 32], Tuned)** | **99.90%** | **100.00%** | **99.80%** | **99.90%** | **99.999%** | **99.999%** |
| **Adversarial Evasion Traffic (Baseline)** | `0.00%` | `0.00%` | `0.00%` | `0.00%` | — | — |
| **Adversarially Retrained Model (Hardened)**| **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** | **100.00%** |

---

## 🔬 Feature Engineering Specification

The machine learning models ingest 14 specialized domain features:

| Feature Name | Category | Formulation | Cybersecurity Operational Rationale |
| :--- | :--- | :--- | :--- |
| `shannon_entropy` | Information Theory | $H(X) = -\sum p(x) \log_2 p(x)$ | Quantifies character randomness. Encrypted exfiltration & DGAs score $H > 3.8$; natural domains score $H < 3.2$. |
| `domain_length` | Structural | $\text{Len}(\text{FQDN})$ | Attackers maximize exfiltration payload per query close to the 63-character label limit. |
| `subdomain_length` | Structural | $\text{Len}(\text{Subdomain})$ | Exfiltration scripts inject serialized data dumps directly into subdomain labels. |
| `subdomain_count` | Structural | $\text{Count('.') in FQDN}$ | Identifies hierarchical chunking patterns used by tunneling protocols. |
| `vowel_ratio` | Linguistic | $\text{Vowels} / \text{Length}$ | Natural domains balance vowels (~35–45%). Random DGAs and hex strings show extreme vowel deficits ($< 15\%$). |
| `consonant_ratio` | Linguistic | $\text{Consonants} / \text{Length}$ | Pronounceability metric. DGAs create unpronounceable consonant clusters. |
| `digit_ratio` | Lexical | $\text{Digits} / \text{Length}$ | Standard domains rarely contain high digit densities; encoded data displays heavy numerical ratios. |
| `hex_ratio` | Encoding | $\text{Hex chars} / \text{Length}$ | Detects hexadecimal data leakage dumps from tools like DNSCat2 or Cobalt Strike. |
| `consecutive_consonants`| Linguistic | Max contiguous consonants | DGA generators routinely produce sequences of 5+ consecutive consonants. |
| `consecutive_digits` | Encoding | Max contiguous digits | Identifies packet chunk counters, timestamps, or fragmented IP addresses. |
| `bigram_entropy` | Markov Transition | 2-gram transition randomness | Natural language follows predictable letter transitions; DGAs exhibit chaotic bi-gram distributions. |
| `special_char_ratio` | Lexical | Hyphens & underscores ratio | Detects chunk header separators used in exfiltration scripts. |
| `payload_bytes` | Network Flow | Total query byte size | Tunneling packets carry 120–250 bytes versus normal lookups (15–45 bytes). |
| `ttl_value` | Network Protocol | Time-To-Live in seconds | Fast-Flux botnets use ultra-low TTLs (0–60s) to evade IP blacklists; benign domains use 300–86,400s. |

---

## 🛡️ Adversarial Attack Simulation & Defense Mitigation

### 1. The Evasion Attack
Attackers who know security models monitor character entropy construct **Dictionary-Blended DGAs (Suppobox / Matsnu attacks)**:
* Rather than random strings, they concatenate dictionary words with benign corporate subdomains (e.g., `portal.silvercrystal-cloud.com`).
* This depresses Shannon entropy ($H < 3.1$) and mimics legitimate vowel ratios (~40%).
* **Result:** Baseline models collapsed to **0.00% detection accuracy**, misclassifying 100% of the evasion traffic as benign.

### 2. The Defense Mitigation (Adversarial Retraining)
* **Adversarial Augmentation:** We injected 1,000 synthetic dictionary-blended evasion samples into the training dataset.
* **Secondary Invariants:** The model was forced to learn deeper orthogonal discriminators: bi-gram transitions, sub-label dot frequencies, and network carriage bytes.
* **Result:** Detection accuracy on unseen adversarial evasion traffic was fully restored to **100.00%**.

---

## 💡 Explainable AI (XAI) for Non-Technical Stakeholders

When an automated model blocks a domain, non-technical executives and legal counsel require interpretable evidence rather than raw model probabilities.

Our pipeline translates **TreeSHAP** feature attributions into an automated **Executive Incident Risk Card**:

```text
=========================================================================================
                    EXECUTIVE NON-TECHNICAL INCIDENT EXPLANATION (XAI CARD)
=========================================================================================
Alert ID: #SEC-DNS-2026-8942             Threat Level: HIGH SEVERITY
Target Domain: '7f9a2b1c4e.chunk49.data-export-corp.xyz'
Timestamp: 2026-11-26 21:52:19           Action Taken: QUARANTINED & BLOCKED

Plain-English Business Risk Drivers:
1. ABNORMAL DATA CARRIAGE (Weight: 31.4%): The outbound DNS request was carrying 218 bytes
   of hidden payload data—over 6 times larger than normal corporate web browsing queries.
2. SCRAMBLED TEXT SIGNATURE (Weight: 26.2%): The domain name showed an extreme randomness
   score of 4.31, consistent with encrypted or password-protected information.
3. ENCODED CHUNKS (Weight: 22.8%): 88.5% of characters were hex-encoded fragments, matching
   known data exfiltration extraction scripts.
4. EPHEMERAL RECORD LIFE (Weight: 14.1%): The domain was configured to self-destruct in
   10 seconds (Fast-Flux), a classic evasion technique used by cybercriminals.

BUSINESS OUTCOME: Automated AI defenses blocked 1.8 MB of intellectual property from
escaping the corporate perimeter with zero manual analyst lag.
=========================================================================================
```

---

## ⚖️ Ethics, Privacy, and Corporate Governance

1. **Surveillance & GDPR Compliance:** DNS query logging captures personal digital traces (medical searches, financial lookups, union associations). To comply with **GDPR Article 5 (Data Minimization)**, client IP addresses are salted and hashed at ingestion.
2. **False-Positive Disciplinary Protection:** Legitimate Content Delivery Networks (CDNs like Akamai and CloudFront) generate high-entropy asset hashes. An uncalibrated AI could trigger wrongful employee interrogation. We implement **Mandatory Human-in-the-Loop** verification before any punitive action is taken.
3. **Role-Based Access Control (RBAC):** Raw unencrypted DNS payloads can only be viewed after dual-key authorization from InfoSec and Corporate Legal.

---

## 📁 Repository Structure

```text
├── dns_dga_detection_capstone.ipynb   # Complete interactive Jupyter/Colab notebook
├── train_and_evaluate.py              # Standalone Python training & evaluation pipeline
├── dns_exfiltration_dga_dataset.csv   # 15,000-record structured threat dataset
├── model_evaluation_metrics.csv       # Summary metrics across all model families
├── make_notebook.py                   # Generator script for Jupyter Notebook
├── build_capstone_pdf.py              # ReportLab generation script for the Capstone report
├── figures/                           # 10 High-resolution diagnostic figures:
│   ├── fig1_class_distribution.png
│   ├── fig2_entropy_vs_length.png
│   ├── fig3_payload_and_ttl.png
│   ├── fig4_rf_confusion_matrix.png
│   ├── fig5_mlp_loss_curve.png
│   ├── fig6_tuned_nn_confusion_matrix.png
│   ├── fig7_roc_comparison.png
│   ├── fig8_adversarial_mitigation.png
│   ├── fig9_xai_feature_importance.png
│   └── fig10_stakeholder_xai_card.png
└── README.md                          # Project documentation and setup guide
```

*(Note: The full academic PDF report `AI_Cybersecurity_Elaborative_Report_DNS_Threats.pdf` is retained locally and excluded from this repository as requested).*

---

## 🚀 Installation & How to Run

### Prerequisites
* Python 3.10+
* Virtual environment (recommended)

### 1. Clone the Repository
```bash
git clone https://github.com/anmolnagal/ai-dns-threat-detection.git
cd ai-dns-threat-detection
```

### 2. Install Dependencies
```bash
pip install numpy pandas scikit-learn matplotlib seaborn reportlab
```

### 3. Run the Machine Learning Pipeline
```bash
python train_and_evaluate.py
```
This script will:
* Load / regenerate the dataset
* Compute all 14 engineered features
* Train Random Forest and Deep MLP models
* Run hyperparameter tuning
* Execute the adversarial evasion and defense experiment
* Calculate XAI attributions and output stakeholder cards
* Save all figures into the `figures/` directory

### 4. Run the Jupyter Notebook
```bash
jupyter notebook dns_dga_detection_capstone.ipynb
```

---

## 👨‍🎓 Author Information
* **Name:** Anmol Nagal
* **Roll Number:** 2301730283
* **Degree:** B.Tech – Computer Science and Engineering (AI/ML)
* **Section:** Section E
* **Institution:** AI in Cyber Security Cohort
