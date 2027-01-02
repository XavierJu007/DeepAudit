"""
敏感信息加密服务
使用 Fernet 对称加密算法加密 API Key 等敏感信息
"""

import base64
import hashlib
import json
import logging
from functools import lru_cache
from typing import Any, Optional

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from app.core.config import settings

logger = logging.getLogger(__name__)


def _derived_key(passphrase: str) -> bytes:
    return base64.urlsafe_b64encode(hashlib.sha256(passphrase.encode()).digest())


@lru_cache(maxsize=1)
def _keyring(configured_keys: str, legacy_secret: str) -> MultiFernet:
    ciphers = []
    for key in configured_keys.split(","):
        key = key.strip()
        if key:
            try:
                cipher = Fernet(key.encode())
            except ValueError:
                cipher = Fernet(_derived_key(key))
            ciphers.append(cipher)
    ciphers.append(Fernet(_derived_key(legacy_secret)))
    return MultiFernet(ciphers)


class EncryptionService:
    """加密服务 - 用于加密和解密敏感信息"""

    _instance: Optional["EncryptionService"] = None

    def __new__(cls) -> "EncryptionService":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    @property
    def keyring(self) -> MultiFernet:
        return _keyring(settings.ENCRYPTION_KEYS, settings.SECRET_KEY)

    def encrypt(self, plaintext: str) -> str:
        """
        加密明文字符串

        Args:
            plaintext: 要加密的明文

        Returns:
            加密后的密文（base64编码）
        """
        if not plaintext:
            return ""

        encrypted = self.keyring.encrypt(plaintext.encode("utf-8"))
        return encrypted.decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        """
        解密密文字符串

        Args:
            ciphertext: 要解密的密文（base64编码）

        Returns:
            解密后的明文
        """
        if not ciphertext:
            return ""

        try:
            decrypted = self.keyring.decrypt(ciphertext.encode("utf-8"))
            return decrypted.decode("utf-8")
        except InvalidToken:
            if ciphertext.startswith("gAAAAA"):
                logger.warning(
                    "Cannot decrypt Fernet credential: invalid token or missing encryption key"
                )
            return ciphertext

    def is_encrypted(self, value: str) -> bool:
        """
        检查值是否已加密

        Args:
            value: 要检查的值

        Returns:
            是否已加密
        """
        if not value:
            return False

        try:
            # 尝试解密，如果成功说明是加密的
            self.keyring.decrypt(value.encode("utf-8"))
            return True
        except InvalidToken:
            return False


# 全局加密服务实例
encryption_service = EncryptionService()


def encrypt_sensitive_data(data: str) -> str:
    """加密敏感数据的便捷函数"""
    return encryption_service.encrypt(data)


def decrypt_sensitive_data(data: str) -> str:
    """解密敏感数据的便捷函数"""
    return encryption_service.decrypt(data)


def reencrypt_value(value: str) -> str:
    """Rotate a credential onto the primary key, preserving its Fernet timestamp."""
    if not value:
        return ""
    try:
        return encryption_service.keyring.rotate(value.encode()).decode()
    except InvalidToken:
        if value.startswith("gAAAAA"):
            logger.warning(
                "Cannot rotate Fernet credential: invalid token or missing encryption key"
            )
            raise
        return encrypt_sensitive_data(value)


def _is_encrypted_with_primary(value: str) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        encryption_service.keyring._fernets[0].decrypt(value.encode("utf-8"))
        return True
    except InvalidToken:
        return False


def protect_embedding_key(other_config: dict[str, Any]) -> dict[str, Any]:
    """Encrypt or rotate the embedding credential onto the primary key."""
    embedding = other_config.get("embedding_config")
    if not isinstance(embedding, dict):
        return other_config
    key = embedding.get("api_key")
    if not isinstance(key, str) or not key or _is_encrypted_with_primary(key):
        return other_config
    return {**other_config, "embedding_config": {**embedding, "api_key": reencrypt_value(key)}}


def without_embedding_key(other_config: dict[str, Any]) -> dict[str, Any]:
    embedding = other_config.get("embedding_config")
    if not isinstance(embedding, dict) or "api_key" not in embedding:
        return other_config
    return {
        **other_config,
        "embedding_config": {k: v for k, v in embedding.items() if k != "api_key"},
    }


def protect_ssh_key(other_config: dict[str, Any]) -> dict[str, Any]:
    """Encrypt or rotate sshPrivateKey onto the primary key."""
    key = other_config.get("sshPrivateKey")
    if not isinstance(key, str) or not key or _is_encrypted_with_primary(key):
        return other_config
    return {**other_config, "sshPrivateKey": reencrypt_value(key)}


def without_ssh_key(other_config: dict[str, Any]) -> dict[str, Any]:
    if "sshPrivateKey" not in other_config:
        return other_config
    return {k: v for k, v in other_config.items() if k != "sshPrivateKey"}


# 需要加密的敏感字段列表
SENSITIVE_LLM_FIELDS = [
    "llmApiKey",
    "geminiApiKey",
    "openaiApiKey",
    "claudeApiKey",
    "qwenApiKey",
    "deepseekApiKey",
    "zhipuApiKey",
    "moonshotApiKey",
    "baiduApiKey",
    "minimaxApiKey",
    "doubaoApiKey",
    "openrouterApiKey",
    "siliconflowApiKey",
    "xaiApiKey",
    "mistralApiKey",
    "groqApiKey",
    "togetherApiKey",
    "fireworksApiKey",
    "azureApiKey",
    "llmCustomHeaders",
]
SENSITIVE_OTHER_FIELDS = [
    "githubToken",
    "gitlabToken",
    "giteaToken",
    "bitbucketToken",
    "gitblitToken",
]


def encrypt_config(
    config: dict[str, Any], sensitive_fields: list[str], *, accept_encrypted: bool = False
) -> dict[str, Any]:
    """加密配置中的敏感字段"""
    encrypted = config.copy()
    for field in sensitive_fields:
        if field in encrypted and encrypted[field]:
            value = encrypted[field]
            if field == "llmCustomHeaders" and isinstance(value, dict):
                value = json.dumps(value, ensure_ascii=False)
            encrypted[field] = (
                reencrypt_value(value) if accept_encrypted else encrypt_sensitive_data(value)
            )
    return encrypted


def decrypt_config(config: dict[str, Any], sensitive_fields: list[str]) -> dict[str, Any]:
    """解密配置中的敏感字段"""
    decrypted = config.copy()
    for field in sensitive_fields:
        if isinstance(decrypted.get(field), str) and decrypted[field]:
            decrypted[field] = decrypt_sensitive_data(decrypted[field])
    return decrypted
