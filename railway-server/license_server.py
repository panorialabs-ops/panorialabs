from dotenv import load_dotenv

from panoria_server import create_app

# Cargar variables del .env
load_dotenv()

app = create_app()


if __name__ == "__main__":
    settings = app.config["PANORIA_SETTINGS"]
    app.run(host="0.0.0.0", port=settings.port)
