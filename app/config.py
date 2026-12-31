from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Read from the environment or the .env file. No default on purpose:
    # the app refuses to start without a real secret.
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_MINUTES: int = 15
    REFRESH_TOKEN_DAYS: int = 7

    model_config = SettingsConfigDict(env_file=".env")


settings = Settings()
