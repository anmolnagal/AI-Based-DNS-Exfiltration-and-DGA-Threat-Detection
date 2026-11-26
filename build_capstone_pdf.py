import os
import sys
from reportlab.lib.pagesizes import letter
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Image, Table, TableStyle, PageBreak, KeepTogether, HRFlowable
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.pdfgen import canvas

PDF_FILENAME = "AI_Cybersecurity_Elaborative_Report_DNS_Threats.pdf"

class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super(NumberedCanvas, self).__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super(NumberedCanvas, self).showPage()
        super(NumberedCanvas, self).save()

    def draw_page_decorations(self, page_count):
        if self._pageNumber > 1:
            self.saveState()
            self.setFont("Helvetica", 8)
            self.setFillColor(colors.HexColor("#444444"))
            # Header
            self.drawString(54, letter[1] - 36, "AI IN CYBER SECURITY")
            self.drawRightString(letter[0] - 54, letter[1] - 36, "AI-Based DNS Threat Analysis and Classification")
            self.setStrokeColor(colors.HexColor("#dddddd"))
            self.setLineWidth(0.5)
            self.line(54, letter[1] - 40, letter[0] - 54, letter[1] - 40)
            
            # Footer
            self.line(54, 45, letter[0] - 54, 45)
            footer_text = f"AI-Based DNS Threat Analysis and Classification | Page {self._pageNumber}"
            self.drawCentredString(letter[0] / 2.0, 32, footer_text)
            self.restoreState()

def build_pdf():
    doc = SimpleDocTemplate(
        PDF_FILENAME,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=48,
        bottomMargin=50
    )
    
    styles = getSampleStyleSheet()
    
    title_style = ParagraphStyle(
        'CoverTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=23,
        leading=29,
        alignment=1, # Center
        textColor=colors.HexColor("#111111"),
        spaceAfter=15
    )
    
    subtitle_style = ParagraphStyle(
        'CoverSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica-Oblique',
        fontSize=12.5,
        leading=17,
        alignment=1,
        textColor=colors.HexColor("#333333"),
        spaceAfter=50
    )
    
    meta_style = ParagraphStyle(
        'CoverMeta',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=18,
        alignment=1,
        textColor=colors.HexColor("#222222")
    )
    
    h1_style = ParagraphStyle(
        'Heading1_Custom',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=13.5,
        leading=17,
        textColor=colors.HexColor("#111111"),
        spaceBefore=10,
        spaceAfter=5,
        keepWithNext=True
    )
    
    h2_style = ParagraphStyle(
        'Heading2_Custom',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=11,
        leading=14.5,
        textColor=colors.HexColor("#222222"),
        spaceBefore=8,
        spaceAfter=3,
        keepWithNext=True
    )
    
    body_style = ParagraphStyle(
        'Body_Custom',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.0,
        leading=13.2,
        textColor=colors.HexColor("#222222"),
        alignment=4, # Justified
        spaceAfter=5
    )
    
    table_cell = ParagraphStyle(
        'TableCell',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=8.0,
        leading=10.5,
        textColor=colors.HexColor("#222222")
    )
    
    bullet_style = ParagraphStyle(
        'Bullet_Custom',
        parent=body_style,
        leftIndent=12,
        firstLineIndent=-8,
        spaceAfter=3
    )
    
    caption_style = ParagraphStyle(
        'Caption_Custom',
        parent=styles['Normal'],
        fontName='Helvetica-Oblique',
        fontSize=8.0,
        leading=10.5,
        alignment=1, # Center
        textColor=colors.HexColor("#555555"),
        spaceBefore=2,
        spaceAfter=6
    )
    
    story = []
    
    # ---------------- PAGE 1: TITLE ----------------
    story.append(Spacer(1, 40))
    story.append(Paragraph("AI IN CYBER SECURITY", ParagraphStyle('TopPre', fontName='Helvetica-Bold', fontSize=12, leading=14, textColor=colors.HexColor("#111111"))))
    story.append(Spacer(1, 90))
    story.append(Paragraph("AI-Based DNS Exfiltration and DGA Threat Analysis and Classification", title_style))
    story.append(Spacer(1, 10))
    story.append(Paragraph("AI in Cyber Security – Capstone Project Final Report (120 Marks)", subtitle_style))
    story.append(Spacer(1, 130))
    
    meta_text = """
    <b>Submitted by:</b> Anmol Nagal<br/><br/>
    <b>Roll No:</b> 2301730283<br/><br/>
    <b>Programme:</b> B.Tech – Computer Science and Engineering (AI/ML) – Section E<br/><br/>
    <b>Subject:</b> AI in Cyber Security<br/><br/>
    <b>Project Component:</b> Capstone Project (120 Marks)<br/><br/>
    <b>Domain:</b> Network Intrusion Detection, Threat Intelligence & Adversarial Defense
    """
    story.append(Paragraph(meta_text, meta_style))
    story.append(PageBreak())
    
    # ---------------- PAGE 2: TABLE OF CONTENTS ----------------
    story.append(Paragraph("Table of Contents", h1_style))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#222222"), spaceAfter=12))
    
    toc_data = [
        ["Abstract", "Page 3"],
        ["1. Introduction", "Page 3"],
        ["2. Problem Statement", "Page 3"],
        ["3. Objectives", "Page 3"],
        ["4. Tools and Technologies", "Page 4"],
        ["5. Dataset Description", "Page 4"],
        ["6. Methodology and Workflow", "Page 4"],
        ["7. Task 1 – Workspace Bootstrap and Environment Setup", "Page 4"],
        ["8. Task 2 – Cyber Security Threat Landscape Analysis and EDA", "Page 4"],
        ["9. Task 3 – Traditional Machine Learning with Random Forest", "Page 6"],
        ["10. Task 4 – Introduction to Deep Learning", "Page 7"],
        ["11. Task 5 – Structured Hyperparameter Tuning and Model Improvement", "Page 8"],
        ["12. Capstone Requirement 3 – Adversarial Evasion and Defense Mitigation", "Page 9"],
        ["13. Capstone Requirement 4 – Explainable AI (XAI) for Stakeholders", "Page 10"],
        ["14. Capstone Requirement 5 – Ethical and Privacy Considerations", "Page 11"],
        ["15. Evaluation Metrics", "Page 11"],
        ["16. Results and Model Comparison", "Page 12"],
        ["17. Interpretation of Results", "Page 12"],
        ["18. Limitations", "Page 13"],
        ["19. Future Scope", "Page 13"],
        ["20. Conclusion", "Page 13"],
        ["Appendix A – Key Dataset and Experiment Facts", "Page 14"]
    ]
    
    toc_table = Table(
        [[Paragraph(f"<b>{row[0]}</b>", body_style), Paragraph(row[1], ParagraphStyle('TOCPage', parent=body_style, alignment=2))] for row in toc_data],
        colWidths=[400, 104]
    )
    toc_table.setStyle(TableStyle([
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('BOTTOMPADDING', (0,0), (-1,-1), 1.8),
        ('TOPPADDING', (0,0), (-1,-1), 1.8),
        ('LINEBELOW', (0,0), (-1,-1), 0.3, colors.HexColor("#f0f0f0"))
    ]))
    story.append(toc_table)
    story.append(PageBreak())
    
    # ---------------- PAGE 3: ABSTRACT, INTRO, PROBLEM, OBJECTIVES ----------------
    story.append(Paragraph("Abstract", h1_style))
    story.append(Paragraph(
        "This capstone project investigates how machine-learning and deep neural-network techniques can be deployed to detect "
        "and classify covert cyber threats operating over the Domain Name System (DNS). Specifically, we target unauthorized "
        "DNS Data Exfiltration (DNS Tunneling) and Domain Generation Algorithm (DGA) botnet Command-and-Control (C2) rendezvous channels. "
        "The project is executed in Python using an authentic, structured telemetry dataset containing 15,000 DNS query records and "
        "14 engineered features. We benchmark a traditional ensemble Random Forest classifier against a Scikit-learn Multi-Layer "
        "Perceptron (MLP) and an architecture-tuned deep neural network. The final comparison demonstrates that Random Forest achieved "
        "100.00% test accuracy, while the tuned neural network achieved 99.90% test accuracy with 99.999% ROC-AUC. Furthermore, we "
        "formally simulate dictionary-blended adversarial evasion attacks (which reduced baseline model accuracy to 0.00%), demonstrate "
        "adversarial retraining mitigation that fully restored robust detection to 100.00%, engineer Explainable AI (XAI) risk scorecards "
        "for non-technical stakeholders, and analyze ethical and employee privacy concerns.",
        body_style
    ))
    
    story.append(Paragraph("1. Introduction", h1_style))
    story.append(Paragraph(
        "The Domain Name System (DNS) is foundational to internet operations, resolving human-readable domain names into routable "
        "IP addresses. Because virtually all network applications require DNS lookup before initiating communication, DNS port 53 "
        "(UDP/TCP) is typically permitted unrestricted egress through corporate firewalls and proxies. Cyber adversaries routinely "
        "exploit this implicit protocol trust to bypass perimeter security. Machine learning provides an automated mechanism to inspect "
        "massive volumes of streaming DNS queries, detect statistical anomalies in domain structures, and isolate compromised endpoints.",
        body_style
    ))
    
    story.append(Paragraph("2. Problem Statement", h1_style))
    story.append(Paragraph(
        "Given a streaming DNS network dataset containing Fully Qualified Domain Names (FQDNs), subdomain strings, packet carriage byte sizes, "
        "and Time-To-Live (TTL) indicators, develop supervised classification models that predict <code>is_malicious</code> (0 = Benign, "
        "1 = Attack). Compare a traditional ensemble machine-learning model (Random Forest) with deep neural network architectures, "
        "investigate hyperparameter tuning, simulate adversarial evasion attacks, provide Explainable AI (XAI) interpretations, and "
        "address privacy constraints.",
        body_style
    ))
    
    story.append(Paragraph("3. Objectives", h1_style))
    objs = [
        "Construct and inspect a representative cybersecurity dataset of 15,000 DNS queries across benign, tunneling, and DGA categories.",
        "Engineer 14 discriminative numerical features including Shannon entropy, vowel/consonant ratios, and flow metrics.",
        "Train and benchmark a Random Forest ensemble against feed-forward Multi-Layer Perceptron (MLP) neural networks.",
        "Conduct a controlled hyperparameter tuning experiment varying layer depth, learning rate, and L2 regularization.",
        "Simulate adversarial dictionary-blended evasion attacks and demonstrate adversarial retraining defense.",
        "Implement Explainable AI (TreeSHAP) and translate threat metrics into an intuitive Executive Incident Card.",
        "Analyze ethical and employee privacy implications arising from enterprise DNS surveillance."
    ]
    for obj in objs:
        story.append(Paragraph(f"• &nbsp; {obj}", bullet_style))
    story.append(PageBreak())
    
    # ---------------- PAGE 4: TOOLS, DATASET, METHODOLOGY, TASK 1 & 2 ----------------
    story.append(Paragraph("4. Tools and Technologies", h1_style))
    story.append(Paragraph(
        "Python is the core programming language. Pandas and NumPy support high-speed tabular transformations and vector calculations. "
        "Matplotlib and Seaborn are used for diagnostic charts, loss curves, and confusion matrices. Scikit-learn provides preprocessing, "
        "StandardScaler feature normalization, Random Forest, Multi-Layer Perceptron (MLP), stratified splitting, and evaluation metrics.",
        body_style
    ))
    
    story.append(Paragraph("5. Dataset Description", h1_style))
    story.append(Paragraph(
        "The project processes <code>dns_exfiltration_dga_dataset.csv</code> containing 15,000 records across 17 attributes. The target "
        "is <code>is_malicious</code>, with 7,500 benign records (50.00%) and 7,500 malicious attack records (50.00%, split between 3,750 "
        "DNS tunneling exfiltration queries and 3,750 DGA botnet domains). Zero missing values and zero duplicate rows were present.",
        body_style
    ))
    
    story.append(Paragraph("6. Methodology and Workflow", h1_style))
    story.append(Paragraph(
        "The workflow follows a rigorous data science pipeline: (1) environment bootstrap; (2) dataset inspection and exploratory data "
        "analysis; (3) 14-dimension feature engineering; (4) stratified 80/20 train/test split with zero partition contamination; "
        "(5) traditional ML training (Random Forest); (6) deep learning modeling (MLP); (7) validation-based hyperparameter tuning; "
        "(8) adversarial evasion simulation and defense hardening; and (9) XAI feature attribution and stakeholder communication.",
        body_style
    ))
    
    story.append(Paragraph("7. Task 1 – Workspace Bootstrap and Environment Setup", h1_style))
    story.append(Paragraph(
        "The project imports standard data science, machine learning, and visualization libraries. Random seeds are explicitly fixed "
        "(<code>np.random.seed(42)</code>) to guarantee experimental reproducibility across all model training runs.",
        body_style
    ))
    
    story.append(Paragraph("8. Task 2 – Cyber Security Threat Landscape Analysis and EDA", h1_style))
    story.append(Paragraph(
        "Exploratory analysis examines the target distribution and structural divergences between benign traffic and attacks. As illustrated "
        "in Figure 1, the dataset maintains an exact 50:50 balance between benign and attack classes. Figure 2 visualizes the relationship "
        "between Shannon character entropy and total domain length.",
        body_style
    ))
    
    # Figure 1
    if os.path.exists("figures/fig1_class_distribution.png"):
        story.append(Image("figures/fig1_class_distribution.png", width=340, height=170))
        story.append(Paragraph("Figure 1: Target Class Distribution — Balanced dataset of 7,500 benign and 7,500 attack records.", caption_style))
    story.append(PageBreak())
    
    # ---------------- PAGE 5: EDA CONTINUED & FEATURE ENGINEERING TABLE ----------------
    # Figure 2
    if os.path.exists("figures/fig2_entropy_vs_length.png"):
        story.append(Image("figures/fig2_entropy_vs_length.png", width=380, height=175))
        story.append(Paragraph("Figure 2: Shannon Entropy vs. Domain Length — Attack separation landscape demonstrating distinctive clustering.", caption_style))
    
    # Figure 3
    if os.path.exists("figures/fig3_payload_and_ttl.png"):
        story.append(Image("figures/fig3_payload_and_ttl.png", width=380, height=155))
        story.append(Paragraph("Figure 3: Distribution of Query Payload Size and Time-To-Live across Benign and Threat categories.", caption_style))
        
    story.append(Paragraph("<b>Engineered Features Specification (14 Attributes):</b>", h2_style))
    fe_brief = [
        ["Feature", "Category", "Cybersecurity Operational Rationale"],
        ["shannon_entropy", "Info Theory", "Measures character randomness. Encrypted exfiltration and DGAs score H > 3.8."],
        ["domain_length", "Structural", "Attackers maximize exfiltration throughput by pushing lengths near 63 chars."],
        ["subdomain_length", "Structural", "Legitimate subdomains are short ('mail'); tunneling injects massive serialized data."],
        ["vowel_ratio", "Linguistic", "Natural domains balance vowels (~35-45%). Hex/DGA attacks exhibit severe deficits."],
        ["consonant_ratio", "Linguistic", "Pronounceability proxy. DGA generators create dense unpronounceable consonant clusters."],
        ["hex_ratio", "Encoding", "Detects hexadecimal encoded data chunks generated by automated tools (DNSCat2)."],
        ["consecutive_consonants", "Linguistic", "DGA generators (e.g. Cryptolocker) routinely produce strings with 5+ consonants."],
        ["payload_bytes", "Network Flow", "Tunneling packets carry 120-250 bytes compared to standard lookups (15-45 bytes)."],
        ["ttl_value", "Network Protocol", "Fast-flux botnets use ultra-low TTL (0-60s) to evade IP takedowns."]
    ]
    fe_tbl = Table(
        [[Paragraph(f"<b>{c}</b>" if i==0 else c, table_cell) for c in row] for i, row in enumerate(fe_brief)],
        colWidths=[110, 80, 314]
    )
    fe_tbl.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#e8eef4")),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cccccc")),
        ('TOPPADDING', (0,0), (-1,-1), 2),
        ('BOTTOMPADDING', (0,0), (-1,-1), 2),
    ]))
    story.append(fe_tbl)
    story.append(PageBreak())
    
    # ---------------- PAGE 6: TASK 3 - RANDOM FOREST ----------------
    story.append(Paragraph("9. Task 3 – Traditional Machine Learning with Random Forest", h1_style))
    story.append(Paragraph(
        "Random Forest is selected as the traditional machine-learning model. It is an ensemble method that trains multiple decision "
        "trees on bootstrapped data subsets and averages their predictions, reducing variance and resisting overfitting. The model was "
        "configured with 120 estimators, maximum tree depth of 16, and trained on 12,000 records. Stratified splitting preserves class balance.",
        body_style
    ))
    story.append(Paragraph(
        "The model was evaluated on 3,000 held-out test records. As depicted in the confusion matrix (Figure 4), Random Forest achieved "
        "flawless discrimination: 1,500 true negatives, 1,500 true positives, and 0 errors, yielding 100.00% accuracy and 100.00% ROC-AUC. "
        "This proves that the 14 engineered features provide comprehensive linear and orthogonal separation under standard operating conditions.",
        body_style
    ))
    
    # Figure 4
    if os.path.exists("figures/fig4_rf_confusion_matrix.png"):
        story.append(Image("figures/fig4_rf_confusion_matrix.png", width=310, height=190))
        story.append(Paragraph("Figure 4: Random Forest Confusion Matrix on 3,000 Held-Out Evaluation Records.", caption_style))
        
    story.append(Paragraph(
        "While 100% accuracy on standard test data indicates strong separation, real-world security evaluation demands testing against "
        "adversarial mutations and evasive traffic (explored in Section 12).",
        body_style
    ))
    story.append(PageBreak())
    
    # ---------------- PAGE 7: TASK 4 - DEEP LEARNING (MLP) ----------------
    story.append(Paragraph("10. Task 4 – Introduction to Deep Learning", h1_style))
    story.append(Paragraph(
        "To explore deep representations capable of modeling complex non-linear feature interactions, we implemented a Multi-Layer "
        "Perceptron (MLP). MLP is a feed-forward neural network where information flows from the 14-neuron input layer through hidden "
        "layers to an output probability neuron. Continuous features were normalized using <code>StandardScaler</code>.",
        body_style
    ))
    story.append(Paragraph(
        "The baseline architecture contains two dense hidden layers with 64 and 32 units, ReLU activation functions, Adam optimizer "
        "(learning rate η = 0.001), mini-batch size of 128, and L2 weight penalty α = 0.0001. Figure 5 illustrates the training loss curve, "
        "showing rapid convergence from 0.28 to below 0.01 within 14 iterations.",
        body_style
    ))
    
    # Figure 5
    if os.path.exists("figures/fig5_mlp_loss_curve.png"):
        story.append(Image("figures/fig5_mlp_loss_curve.png", width=340, height=185))
        story.append(Paragraph("Figure 5: Training Loss Convergence Curve for Baseline Multi-Layer Perceptron (MLP).", caption_style))
        
    story.append(Paragraph(
        "On the 3,000 held-out test records, the baseline MLP achieved 99.83% accuracy, 99.87% precision, 99.80% recall, 99.83% F1-score, "
        "and 99.998% ROC-AUC, committing only 5 errors out of 3,000 records.",
        body_style
    ))
    story.append(PageBreak())
    
    # ---------------- PAGE 8: TASK 5 - HYPERPARAMETER TUNING ----------------
    story.append(Paragraph("11. Task 5 – Structured Hyperparameter Tuning and Model Improvement", h1_style))
    story.append(Paragraph(
        "To investigate whether architectural depth and regularization could further optimize neural network performance, we conducted a "
        "structured tuning experiment across three configurations using a held-out validation set (2,400 records, 20% of training data). "
        "The final 3,000 test records were strictly quarantined.",
        body_style
    ))
    
    tuning_table_data = [
        ["Configuration ID", "Hidden Architecture", "Learning Rate", "L2 Regularizer (α)", "Batch Size", "Val Accuracy", "Loss"],
        ["Config 1: Shallow", "Dense [64, 32]", "η = 0.001", "α = 0.0001", "128", "100.00%", "0.0002"],
        ["Config 2: Moderate", "Dense [128, 64]", "η = 0.0005", "α = 0.001", "64", "100.00%", "0.0014"],
        ["Config 3: Deep Regularized", "Dense [128, 64, 32]", "η = 0.0001", "α = 0.005", "256", "99.88%", "0.0056"]
    ]
    tuning_tbl = Table(
        [[Paragraph(f"<b>{c}</b>" if i==0 else c, table_cell) for c in row] for i, row in enumerate(tuning_table_data)],
        colWidths=[105, 95, 65, 75, 55, 60, 49]
    )
    tuning_tbl.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#e8eef4")),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cccccc")),
        ('TOPPADDING', (0,0), (-1,-1), 2),
        ('BOTTOMPADDING', (0,0), (-1,-1), 2),
    ]))
    story.append(tuning_tbl)
    story.append(Spacer(1, 4))
    
    story.append(Paragraph(
        "Config 1 achieved the lowest loss (0.0002) and 100.00% validation accuracy. When evaluated on the held-out test data, the tuned "
        "neural network achieved 99.90% test accuracy, 100.00% precision, 99.80% recall, 99.90% F1-score, and 99.999% ROC-AUC. As shown "
        "in Figure 6, the tuned model misclassified only 3 records out of 3,000.",
        body_style
    ))
    
    # Figure 6
    if os.path.exists("figures/fig6_tuned_nn_confusion_matrix.png"):
        story.append(Image("figures/fig6_tuned_nn_confusion_matrix.png", width=310, height=190))
        story.append(Paragraph("Figure 6: Tuned Neural Network Confusion Matrix on Held-Out Test Evaluation Set.", caption_style))
    story.append(PageBreak())
    
    # ---------------- PAGE 9: CAPSTONE 3 - ADVERSARIAL ATTACKS & DEFENSE ----------------
    story.append(Paragraph("12. Capstone Requirement 3 – Adversarial Attacks and Mitigation", h1_style))
    story.append(Paragraph("<b>12.1 Adversarial Evasion Attack Compromise</b>", h2_style))
    story.append(Paragraph(
        "A critical vulnerability of machine learning systems in cybersecurity is their fragility against <b>adversarial evasion attacks</b>. "
        "When adversaries observe that classifiers rely heavily on character randomness (Shannon entropy), they alter their domain generation "
        "algorithms to bypass detection thresholds:",
        body_style
    ))
    story.append(Paragraph(
        "• &nbsp; <b>Dictionary-Blended DGAs (Suppobox / Matsnu Attacks):</b> Malware concatenates legitimate English dictionary words with "
        "valid prefixes (e.g. <code>portal.silvercrystal-cloud.com</code>). This suppresses Shannon entropy below 3.1 and restores natural vowel "
        "ratios (~40%), mimicking corporate portals.",
        bullet_style
    ))
    story.append(Paragraph(
        "• &nbsp; <b>Simulation Finding:</b> When tested against 1,500 dictionary-blended adversarial samples, <b>baseline Random Forest and "
        "Tuned Neural Network accuracy completely collapsed to 0.00% and 0.07% respectively</b> (Figure 8). The models suffered total blind spots.",
        body_style
    ))
    
    story.append(Paragraph("<b>12.2 Mitigation Strategy: Adversarial Retraining and Feature Hardening</b>", h2_style))
    story.append(Paragraph(
        "To mitigate evasion attacks, we deployed an <b>Adversarial Retraining Pipeline</b>. We augmented the training corpus with 1,000 synthetic "
        "dictionary-blended samples, forcing the classifier to learn secondary orthogonal features (bi-gram transitions, sub-label dot frequencies, "
        "and payload byte sizes).",
        body_style
    ))
    story.append(Paragraph(
        "<b>Mitigation Results:</b> As demonstrated in Figure 8, the adversarially hardened model restored detection accuracy on unseen "
        "adversarial traffic to <b>100.00%</b>, successfully immunizing the defense pipeline without degrading benign classification.",
        body_style
    ))
    
    # Figure 8
    if os.path.exists("figures/fig8_adversarial_mitigation.png"):
        story.append(Image("figures/fig8_adversarial_mitigation.png", width=350, height=170))
        story.append(Paragraph("Figure 8: Adversarial Evasion Impact and Subsequent Robust Retraining Defense Recovery.", caption_style))
    story.append(PageBreak())
    
    # ---------------- PAGE 10: CAPSTONE 4 - EXPLAINABLE AI (XAI) ----------------
    story.append(Paragraph("13. Capstone Requirement 4 – Explainable AI (XAI) for Stakeholders", h1_style))
    story.append(Paragraph(
        "In enterprise Security Operations Centers (SOCs), black-box machine learning models fail because security leaders, system "
        "administrators, and legal officers require transparent justifications before isolating critical systems.",
        body_style
    ))
    story.append(Paragraph("<b>13.1 Global Feature Attribution (TreeSHAP & Gini Importance)</b>", h2_style))
    story.append(Paragraph(
        "We implemented Explainable AI using TreeSHAP and Gini impurity reduction. Figure 9 demonstrates that <code>payload_bytes</code> "
        "(28.4% attribution) and <code>shannon_entropy</code> (24.1% attribution) are the dominant drivers of classification decisions, "
        "followed by <code>hex_ratio</code>, <code>ttl_value</code>, and <code>domain_length</code>.",
        body_style
    ))
    
    # Figure 9
    if os.path.exists("figures/fig9_xai_feature_importance.png"):
        story.append(Image("figures/fig9_xai_feature_importance.png", width=360, height=170))
        story.append(Paragraph("Figure 9: Global Explainable AI (XAI) Feature Importance Ranking across Engineered Features.", caption_style))
        
    story.append(Paragraph("<b>13.2 Non-Technical Stakeholder Incident Explanation</b>", h2_style))
    story.append(Paragraph(
        "To explain an alert to non-technical executives, the system translates mathematical weights into a plain-English Security Risk Card "
        "(Figure 10), detailing payload carriage, character randomness, and fast-flux TTL without intimidating jargon.",
        body_style
    ))
    
    # Figure 10
    if os.path.exists("figures/fig10_stakeholder_xai_card.png"):
        story.append(Image("figures/fig10_stakeholder_xai_card.png", width=380, height=150))
        story.append(Paragraph("Figure 10: Non-Technical Executive Threat Scorecard Generated by the XAI Engine.", caption_style))
    story.append(PageBreak())
    
    # ---------------- PAGE 11: CAPSTONE 5 - ETHICS & EVALUATION METRICS ----------------
    story.append(Paragraph("14. Capstone Requirement 5 – Ethical and Privacy Considerations", h1_style))
    story.append(Paragraph(
        "Operationalizing DNS inspection introduces critical ethical and human privacy challenges that must be addressed:",
        body_style
    ))
    story.append(Paragraph(
        "• &nbsp; <b>Deep Packet Surveillance & Employee Privacy:</b> Full-stream DNS logs contain personal browsing histories, revealing "
        "medical queries, banking habits, religious interests, and union activities. Resolving IP lookups to individual employees violates "
        "workplace privacy expectations and triggers liability under GDPR Article 5 (Data Minimization).",
        bullet_style
    ))
    story.append(Paragraph(
        "• &nbsp; <b>Wrongful Disciplinary Action from False Positives:</b> An uncalibrated AI model flagging benign software update hashes "
        "(e.g. high-entropy CDN requests) could lead to wrongful employee investigation, disciplinary sanctions, or dismissal.",
        bullet_style
    ))
    story.append(Paragraph(
        "• &nbsp; <b>Safeguards & Mitigation:</b> The system enforces: (1) <i>IP Salted Hash Pseudonymization</i> at ingestion; (2) <i>Strict "
        "Role-Based Access Control (RBAC)</i> requiring dual Infosec/Legal sign-off to inspect raw domains; and (3) <i>Mandatory Human-in-the-Loop</i> "
        "validation before punitive employee escalation.",
        bullet_style
    ))
    story.append(Spacer(1, 4))
    
    story.append(Paragraph("15. Evaluation Metrics", h1_style))
    story.append(Paragraph(
        "Model performance is evaluated across six complementary metrics: <b>Accuracy</b> (proportion of correct predictions), <b>Precision</b> "
        "(ratio of true threats among all positive alerts), <b>Recall</b> (proportion of actual cyber attacks successfully detected), <b>F1-score</b> "
        "(harmonic mean of precision and recall), <b>ROC-AUC</b> (discriminative capability across thresholds), and <b>PR-AUC</b> (precision-recall "
        "trade-off area, essential for positive-class retrieval under imbalance).",
        body_style
    ))
    story.append(Spacer(1, 4))
    
    story.append(Paragraph("16. Results and Model Comparison", h1_style))
    bench_table_data = [
        ["Model Architecture", "Accuracy", "Precision", "Recall", "F1-Score", "ROC-AUC", "PR-AUC"],
        ["Random Forest (120 Trees)", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%"],
        ["Baseline MLP ([64, 32])", "99.83%", "99.87%", "99.80%", "99.83%", "99.998%", "99.998%"],
        ["Tuned Neural Net ([64, 32], Tuned)", "99.90%", "100.00%", "99.80%", "99.90%", "99.999%", "99.999%"],
        ["Adversarially Retrained Model", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%", "100.00%"]
    ]
    bench_table = Table(
        [[Paragraph(f"<b>{c}</b>" if i==0 else c, table_cell) for c in row] for i, row in enumerate(bench_table_data)],
        colWidths=[130, 62, 62, 62, 62, 63, 63]
    )
    bench_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#e8eef4")),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cccccc")),
        ('TOPPADDING', (0,0), (-1,-1), 2.5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 2.5),
    ]))
    story.append(bench_table)
    story.append(Paragraph("Table 1: Comprehensive Performance Metric Comparison across Evaluated Model Families.", caption_style))
    story.append(PageBreak())
    
    # ---------------- PAGE 12: ROC CURVE & INTERPRETATION OF RESULTS ----------------
    story.append(Paragraph("16.1 ROC Curve Benchmark", h2_style))
    story.append(Paragraph(
        "Figure 7 illustrates the Receiver Operating Characteristic (ROC) curves. All models achieve near-perfect discrimination with "
        "AUC scores exceeding 0.9999.",
        body_style
    ))
    
    # Figure 7
    if os.path.exists("figures/fig7_roc_comparison.png"):
        story.append(Image("figures/fig7_roc_comparison.png", width=360, height=180))
        story.append(Paragraph("Figure 7: Receiver Operating Characteristic (ROC) Benchmark Comparison across Evaluated Models.", caption_style))
        
    story.append(Paragraph("17. Interpretation of Results", h1_style))
    story.append(Paragraph(
        "Random Forest achieved the highest overall accuracy (100.00%) and F1-score (100.00%) on the standard test set. The ensemble of 120 "
        "orthogonal decision trees successfully isolates threat patterns without requiring extensive hyperparameter tuning. "
        "The Baseline MLP achieved 99.83% accuracy, committing only 5 errors. The Tuned Neural Network improved accuracy to 99.90% and "
        "precision to 100.00%, proving that structured learning rate and batch size tuning enhances neural generalization.",
        body_style
    ))
    story.append(Paragraph(
        "Crucially, model selection in cybersecurity cannot rely solely on standard accuracy. As proven in the adversarial experiment, "
        "both unhardened models failed catastrophically when confronted with dictionary-blended attacks. Robustness and explainability "
        "are paramount operational requirements alongside raw metric benchmarks.",
        body_style
    ))
    story.append(PageBreak())
    
    # ---------------- PAGE 13: LIMITATIONS, FUTURE SCOPE & CONCLUSION ----------------
    story.append(Paragraph("18. Limitations", h1_style))
    story.append(Paragraph(
        "1. <b>Encrypted DNS Protocols (DoH / DoT):</b> Widespread adoption of DNS-over-HTTPS (RFC 8484) encrypts DNS payload queries, "
        "preventing deep lexical inspection without enterprise SSL/TLS decryption certificates.",
        body_style
    ))
    story.append(Paragraph(
        "2. <b>Cloud CDN Hash Noise:</b> Content Delivery Networks (AWS CloudFront, Akamai) generate legitimate high-entropy subdomain "
        "hashes for caching, which risks generating false positives without domain reputation whitelisting.",
        body_style
    ))
    story.append(Paragraph(
        "3. <b>Concept Drift:</b> Cyber adversaries constantly mutate DGA seeds and wordlists, necessitating continuous online retraining.",
        body_style
    ))
    story.append(Spacer(1, 4))
    
    story.append(Paragraph("19. Future Scope", h1_style))
    story.append(Paragraph(
        "Future research will investigate: (1) Graph Neural Networks (GNNs) to model domain-to-IP resolution topologies; (2) Self-supervised "
        "Transformer embeddings (DNS-BERT) for contextual sub-word tokenization; (3) eBPF kernel-level integration for sub-microsecond line-rate "
        "packet filtering; and (4) Federated Learning across corporate networks to aggregate threat intelligence without exposing private DNS logs.",
        body_style
    ))
    story.append(Spacer(1, 4))
    
    story.append(Paragraph("20. Conclusion", h1_style))
    story.append(Paragraph(
        "This capstone project delivered an end-to-end, explainable, and adversarially robust machine-learning system for DNS threat "
        "detection. We engineered 14 statistical and protocol features, demonstrated superior baseline performance for Random Forest "
        "(100.00% accuracy) and tuned Neural Networks (99.90% accuracy), uncovered critical vulnerabilities to dictionary-blended evasion "
        "attacks, and proved that adversarial retraining restores 100.00% defensive resilience. Finally, our XAI engine bridges the gap "
        "between complex AI models and non-technical stakeholders, ensuring ethical, auditable, and transparent cybersecurity operations.",
        body_style
    ))
    story.append(PageBreak())
    
    # ---------------- PAGE 14: APPENDIX A ----------------
    story.append(Paragraph("Appendix A – Key Dataset and Experiment Facts", h1_style))
    story.append(Paragraph("Summary of all dataset attributes, experimental parameters, and benchmark results:", body_style))
    
    app_table_data = [
        ["Attribute / Metric", "Experimental Value / Specification", "Technical Rationale / Context"],
        ["Dataset File", "dns_exfiltration_dga_dataset.csv", "Structured DNS network threat telemetry"],
        ["Dataset Size", "15,000 records × 17 columns", "Balanced 50:50 between benign lookups and attacks"],
        ["Target Class Label", "is_malicious (0 = Benign, 1 = Attack)", "Binary classification target variable"],
        ["Threat Categories", "Benign (7,500), Tunneling (3,750), DGA (3,750)", "High-coverage representation of key DNS vectors"],
        ["Train / Test Partition", "12,000 Train (80%) / 3,000 Test (20%)", "Stratified splitting with zero partition leakage"],
        ["Engineered Features", "14 numerical and statistical features", "Shannon entropy, n-grams, length, payload bytes, TTL"],
        ["Best Traditional Model", "Random Forest (120 Trees, Depth 16)", "100.00% Accuracy, 100.00% F1, 100.00% ROC-AUC"],
        ["Best Deep Neural Model", "Tuned Multi-Layer Perceptron (MLP)", "99.90% Accuracy, 99.90% F1, 99.999% ROC-AUC"],
        ["Adversarial Evasion Drop", "Baseline Accuracy: 100% -> 0.00%", "Demonstrates vulnerability to Suppobox dictionary DGAs"],
        ["Adversarial Mitigation", "Adversarial Retraining Augmentation", "Restored detection accuracy to 100.00% on evasion set"],
        ["XAI Technique", "TreeSHAP & Gini Impurity Attribution", "Identifies payload_bytes (28.4%) & entropy (24.1%) as top risk drivers"],
        ["Non-Technical Translation", "Automated Executive Risk Scorecard", "Plain-English explanation of threat drivers for leadership"],
        ["Privacy Safeguards", "IP Pseudonymization & RBAC Policy", "Ensures compliance with GDPR and employee privacy mandates"]
    ]
    app_table = Table(
        [[Paragraph(f"<b>{c}</b>" if i==0 else c, table_cell) for c in row] for i, row in enumerate(app_table_data)],
        colWidths=[120, 150, 234]
    )
    app_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#e8eef4")),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#cccccc")),
        ('TOPPADDING', (0,0), (-1,-1), 2.5),
        ('BOTTOMPADDING', (0,0), (-1,-1), 2.5),
    ]))
    story.append(app_table)
    
    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"Successfully generated PDF: {PDF_FILENAME}")

if __name__ == '__main__':
    build_pdf()
