
from flask import Flask, render_template, request, redirect, url_for, send_file, flash
from flask import jsonify
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from io import BytesIO, StringIO
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker
import json
import os

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret")

DB_URL = os.environ.get("DATABASE_URL", "sqlite:///quickscan.db")
engine = create_engine(DB_URL, echo=False, future=True)
Base = declarative_base()
SessionLocal = sessionmaker(bind=engine)

SCHEMA = [
  {
    "label": "Nom du site",
    "name": "nom_du_site",
    "type": "text"
  },
  {
    "label": "Adresse du site",
    "name": "adresse_du_site",
    "type": "text"
  },
  {
    "label": "Nombre de bâtiments sur le site",
    "name": "nombre_de_b_timents_sur_le_site",
    "type": "text"
  },
  {
    "label": "Horaires d’occupation (ex. 6h–22h, 7j/7)",
    "name": "horaires_d_occupation_ex_6h_22h_7j_7",
    "type": "text"
  },
  {
    "label": "Système d’alarme intrusion présent ?",
    "name": "syst_me_d_alarme_intrusion_pr_sent",
    "type": "boolean"
  },
  {
    "label": "Système d’alarme incendie présent ?",
    "name": "syst_me_d_alarme_incendie_pr_sent",
    "type": "boolean"
  },
  {
    "label": "Télésurveillance / monitoring déjà en place ?",
    "name": "t_l_surveillance_monitoring_d_j_en_place",
    "type": "boolean"
  },
  {
    "label": "Accès contrôlés par badges ou clés ?",
    "name": "acc_s_contr_l_s_par_badges_ou_cl_s",
    "type": "textarea"
  },
  {
    "label": "Historique d’incidents sur 12 mois (vols, intrusions, vandalisme)",
    "name": "historique_d_incidents_sur_12_mois_vols_intrusions_vandalisme",
    "type": "textarea"
  },
  {
    "label": "Valeurs / zones critiques à protéger (serveurs, entrepôt, stock sensible)",
    "name": "valeurs_zones_critiques_prot_ger_serveurs_entrep_t_stock_sensible",
    "type": "text"
  },
  {
    "label": "Présence de personnel en dehors des heures ouvrées ?",
    "name": "pr_sence_de_personnel_en_dehors_des_heures_ouvr_es",
    "type": "boolean"
  },
  {
    "label": "Périmètre clôturé et éclairage suffisant ?",
    "name": "p_rim_tre_cl_tur_et_clairage_suffisant",
    "type": "boolean"
  },
  {
    "label": "Caméras présentes ? Si oui, combien et zones couvertes",
    "name": "cam_ras_pr_sentes_si_oui_combien_et_zones_couvertes",
    "type": "text"
  },
  {
    "label": "Procédures d’urgence / évacuation à jour ?",
    "name": "proc_dures_d_urgence_vacuation_jour",
    "type": "boolean"
  },
  {
    "label": "Exigences HSE spécifiques (PPE, consignes, permis de travail)",
    "name": "exigences_hse_sp_cifiques_ppe_consignes_permis_de_travail",
    "type": "textarea"
  },
  {
    "label": "Prestations souhaitées (rondes mobiles, interventions, gardiennage statique)",
    "name": "prestations_souhait_es_rondes_mobiles_interventions_gardiennage_statique",
    "type": "textarea"
  },
  {
    "label": "Points faibles perçus par le client",
    "name": "points_faibles_per_us_par_le_client",
    "type": "text"
  },
  {
    "label": "Priorité d’implémentation (immédiat, 30 jours, 90 jours)",
    "name": "priorit_d_impl_mentation_imm_diat_30_jours_90_jours",
    "type": "text"
  },
  {
    "label": "Contact principal (nom, email, téléphone)",
    "name": "contact_principal_nom_email_t_l_phone",
    "type": "text"
  }
]
WEIGHTS = {
  "syst_me_d_alarme_intrusion_pr_sent": 15,
  "syst_me_d_alarme_incendie_pr_sent": 10,
  "historique_d_incidents_sur_12_mois_vols_intrusions_vandalisme": 15,
  "valeurs_zones_critiques_prot_ger_serveurs_entrep_t_stock_sensible": 10
}

class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    data = Column(Text)  # JSON string
    score = Column(Integer, default=0)
    site = Column(String(255), default="")

Base.metadata.create_all(engine)

def compute_score(data_dict):
    score = 0
    for field, weight in WEIGHTS.items():
        val = data_dict.get(field, "")
        if isinstance(val, str):
            v = val.strip().lower()
        else:
            v = str(val).lower()
        if v in ["oui", "true", "1", "on"]:
            score += int(weight)
        elif v in ["non", "false", "0", "off"]:
            score += 0
        else:
            if "incident" in field and any(k in v for k in ["oui",">=1","1","vol","intrusion","vandalisme","agression"]):
                score += int(weight * 0.2)
            elif any(k in field for k in ["historique", "zones_critiques", "presence_hors_heures"]) and v:
                score += int(weight * 0.6)
    score = min(score, 100)
    return score

def recommendations(score):
    recos = []
    if score < 40:
        recos.append("Mettre en place des rondes mobiles nocturnes (1–3 passages).")
        recos.append("Activer un service d'intervention après alarme (24/7).")
        recos.append("Installer ou fiabiliser l'alarme intrusion et la télésurveillance.")
    elif score < 70:
        recos.append("Optimiser les horaires et itinéraires des rondes mobiles.")
        recos.append("Ajouter du contrôle d’accès et audit des clés/badges.")
        recos.append("Mettre à jour les procédures d’urgence et former le personnel.")
    else:
        recos.append("Maintenir le dispositif, prévoir audit semestriel et tests d'intrusion.")
        recos.append("Compléter par un plan de continuité et exercices d’évacuation.")
    return recos

@app.route("/")
def index():
    return render_template("index.html", schema=SCHEMA)

@app.route("/soumettre", methods=["POST"])
def soumettre():
    form = request.form
    data = {f['name']: form.get(f['name'], '') for f in SCHEMA}
    data['offre_indicative_montant'] = form.get('offre_indicative_montant','')
    data['offre_indicative_commentaires'] = form.get('offre_indicative_commentaires','')
    site = form.get("nom_du_site") or form.get("site") or form.get("adresse_du_site") or "Site sans nom"
    score = compute_score(data)
    with SessionLocal() as db:
        s = Scan(data=json.dumps(data, ensure_ascii=False), score=score, site=site[:255])
        db.add(s)
        db.commit()
        scan_id = s.id
    return redirect(url_for("resultat", scan_id=scan_id))

@app.route("/resultat/<int:scan_id>")
def resultat(scan_id):
    with SessionLocal() as db:
        s = db.get(Scan, scan_id)
        if not s:
            flash("Scan introuvable.", "error")
            return redirect(url_for("index"))
        data = json.loads(s.data)
    recos = recommendations(s.score)
    return render_template("result.html", scan=s, data=data, schema=SCHEMA, recos=recos)

@app.route("/rapport/<int:scan_id>.pdf")
def rapport_pdf(scan_id):
    with SessionLocal() as db:
        s = db.get(Scan, scan_id)
        if not s:
            return "Scan introuvable", 404
        data = json.loads(s.data)
    buffer = BytesIO()
    c = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4
    y = height - 40

    def line(txt, dy=18, bold=False):
        nonlocal y
        if y < 60:
            c.showPage()
            y = height - 40
        if bold:
            c.setFont("Helvetica-Bold", 12)
        else:
            c.setFont("Helvetica", 11)
        c.drawString(40, y, txt[:115])
        y -= dy

    c.setFont("Helvetica-Bold", 16)
    c.drawString(40, y, "QuickScan Sécurité — Rapport")
    y -= 28
    c.setFont("Helvetica", 11)
    line(f"Date : {s.created_at.strftime('%d/%m/%Y %H:%M')}")
    line(f"Site : {s.site}")
    line(f"Score global : {s.score} / 100", dy=22, bold=True)

    line("Recommandations :", dy=18, bold=True)
    for r in recommendations(s.score):
        line(f"• {r}")

    line("", dy=10)
    line("Synthèse des réponses :", bold=True)

    # Offre indicative
    montant = str(data.get('offre_indicative_montant','')).strip()
    comm = str(data.get('offre_indicative_commentaires','')).strip()
    if montant or comm:
        line("", dy=6)
        line("Offre indicative :", bold=True)
        if montant:
            line(f"Montant estimatif : {montant} €/mois")
        if comm:
            line(f"Commentaires : {comm}")

    for f in SCHEMA:
        label = f['label']
        val = str(data.get(f['name'], ''))
        line(f"- {label} : {val}")

    c.showPage()
    c.save()
    buffer.seek(0)
    return send_file(buffer, download_name=f"quickscan_{scan_id}.pdf", as_attachment=True)

@app.route("/admin")
def admin():
    with SessionLocal() as db:
        scans = db.query(Scan).order_by(Scan.created_at.desc()).all()
    return render_template("admin.html", scans=scans)

@app.route("/api/schema")
def api_schema():
    return jsonify(SCHEMA)

if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=False, host="0.0.0.0", port=port)


@app.route("/admin/export.csv")
def export_csv():
    import csv
    si = StringIO()
    writer = csv.writer(si)
    # header
    header = ["id", "date", "site", "score"] + [f['name'] for f in SCHEMA] + ["offre_indicative_montant","offre_indicative_commentaires"]
    writer.writerow(header)
    with SessionLocal() as db:
        rows = db.query(Scan).order_by(Scan.created_at.desc()).all()
        for r in rows:
            d = json.loads(r.data)
            row = [r.id, r.created_at.strftime('%Y-%m-%d %H:%M'), r.site, r.score] + [d.get(f['name'], '') for f in SCHEMA] + [d.get('offre_indicative_montant',''), d.get('offre_indicative_commentaires','')]
            writer.writerow(row)
    out = BytesIO()
    out.write(si.getvalue().encode('utf-8'))
    out.seek(0)
    return send_file(out, download_name="quickscan_export.csv", as_attachment=True, mimetype="text/csv")

