# Panoria3D - Deploy Railway

## Estructura

```text
license_server.py              # entrypoint para Railway / Gunicorn
panoria_server/                # app Flask modular
  config.py
  db.py
  licenses.py
  security.py
  signing.py
  routes/
  templates/
  static/
requirements.txt
Procfile
.env.example
```

## Variables importantes

```text
ADMIN_USER
ADMIN_PASS_HASH
API_HMAC_SECRET
LICENSE_SIGNING_PRIVATE_KEY_PEM
DB_PATH
MONTHLY_LEASE_DURATION_MINUTES
MONTHLY_OFFLINE_GRACE_MINUTES
EXPIRING_WARNING_DAYS
```

## Recomendaciones de deploy

1. Usá un Railway Volume y apuntá `DB_PATH` a ese volumen.
2. Definí `LICENSE_SIGNING_PRIVATE_KEY_PEM` en Railway para que la clave no cambie entre deploys.
3. Dejé `API_HMAC_SECRET` solo para compatibilidad con clientes viejos `/api/validate`.
4. El cliente nuevo usa leases firmadas por el servidor.

## Generar hash admin

```bash
python -c "import hashlib,secrets; s=secrets.token_hex(16); h=hashlib.pbkdf2_hmac('sha256', b'TU_PASSWORD', bytes.fromhex(s), 260000); print(s + ':' + h.hex())"
```

## Duración mensual para pruebas

Valores en minutos:

- `44640` = 31 días
- `1440` = 1 día
- `1` = 1 minuto

Para test rápido:

```text
MONTHLY_LEASE_DURATION_MINUTES=1
MONTHLY_OFFLINE_GRACE_MINUTES=1
```

## Comandos

Local:

```bash
python license_server.py
```

Railway:

```text
web: gunicorn license_server:app --bind 0.0.0.0:$PORT --workers 1 --timeout 30
```
