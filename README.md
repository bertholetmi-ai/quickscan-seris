
# QuickScan Sécurité — Application Flask

Application web simple (FR) pour réaliser un QuickScan sécurité, calculer un score, générer des recommandations et un PDF.

## Lancer en local

```bash
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Ouvrir http://localhost:5000
```

## Déploiement sur Render (gratuit)

1. Créez un dépôt Git (ou uploadez ces fichiers).
2. Sur https://render.com : New > Web Service
3. Runtime: Python 3.x
4. Build Command: `pip install -r requirements.txt`
5. Start Command: `python app.py`
6. (Optionnel) Ajoutez une variable `SECRET_KEY`.

## Personnalisation
- Les champs du formulaire sont définis dans `app.py` (variable `SCHEMA`).
- La pondération du scoring est dans `WEIGHTS` et la fonction `compute_score`.
- Le PDF est généré avec ReportLab (simple et fiable).

## Données
- Par défaut SQLite (`quickscan.db`) est créé à côté de `app.py`.
- Pour Postgres, définissez `DATABASE_URL` (ex: `postgresql+psycopg2://user:pass@host/db`).

Bon scan !
