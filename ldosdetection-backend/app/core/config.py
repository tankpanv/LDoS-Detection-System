from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = Field(default="dev", alias="APP_ENV")
    app_host: str = Field(default="0.0.0.0", alias="APP_HOST")
    app_port: int = Field(default=8034, alias="APP_PORT")

    postgres_host: str = Field(default="127.0.0.1", alias="POSTGRES_HOST")
    postgres_port: int = Field(default=5432, alias="POSTGRES_PORT")
    postgres_db: str = Field(default="ldosdetection", alias="POSTGRES_DB")
    postgres_user: str = Field(default="ldosdetection", alias="POSTGRES_USER")
    postgres_password: str = Field(default="", alias="POSTGRES_PASSWORD")

    redis_host: str = Field(default="127.0.0.1", alias="REDIS_HOST")
    redis_port: int = Field(default=6379, alias="REDIS_PORT")
    redis_password: str = Field(default="", alias="REDIS_PASSWORD")
    redis_db: int = Field(default=0, alias="REDIS_DB")
    redis_pool_size: int = Field(default=10, alias="REDIS_POOL_SIZE")
    redis_min_idle_conns: int = Field(default=5, alias="REDIS_MIN_IDLE_CONNS")

    window_size: int = Field(default=200, alias="WINDOW_SIZE")
    window_step: int = Field(default=50, alias="WINDOW_STEP")

    # Tuned defaults (synthetic suite): prioritize recall while keeping FPR low.
    weight_utr: float = Field(default=0.25, alias="WEIGHT_UTR")
    weight_iat_var: float = Field(default=0.50, alias="WEIGHT_IAT_VAR")
    weight_len_cv: float = Field(default=0.25, alias="WEIGHT_LEN_CV")

    thresh_utr: float = Field(default=0.25, alias="THRESH_UTR")
    thresh_iat_var: float = Field(default=0.25, alias="THRESH_IAT_VAR")
    thresh_len_cv: float = Field(default=0.25, alias="THRESH_LEN_CV")

    continuous_attack_windows: int = Field(default=2, alias="CONTINUOUS_ATTACK_WINDOWS")
    realtime_capture_enabled: bool = Field(default=True, alias="REALTIME_CAPTURE_ENABLED")
    realtime_capture_iface: str = Field(default="", alias="REALTIME_CAPTURE_IFACE")
    realtime_capture_bpf: str = Field(default="tcp", alias="REALTIME_CAPTURE_BPF")
    realtime_capture_max_points: int = Field(default=5000, alias="REALTIME_CAPTURE_MAX_POINTS")
    es_enabled: bool = Field(default=False, alias="ES_ENABLED")
    es_url: str = Field(default="http://127.0.0.1:9200", alias="ES_URL")
    es_index_prefix: str = Field(default="ldos", alias="ES_INDEX_PREFIX")
    es_username: str = Field(default="", alias="ES_USERNAME")
    es_password: str = Field(default="", alias="ES_PASSWORD")
    es_verify_tls: bool = Field(default=True, alias="ES_VERIFY_TLS")
    es_timeout_sec: float = Field(default=3.0, alias="ES_TIMEOUT_SEC")

    @property
    def postgres_dsn(self) -> str:
        pw = self.postgres_password.replace("@", "%40")
        return (
            f"postgresql+psycopg2://{self.postgres_user}:{pw}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def redis_url(self) -> str:
        # redis://:password@host:port/db
        pw = self.redis_password.replace("@", "%40")
        if pw:
            return f"redis://:{pw}@{self.redis_host}:{self.redis_port}/{self.redis_db}"
        return f"redis://{self.redis_host}:{self.redis_port}/{self.redis_db}"


settings = Settings()

