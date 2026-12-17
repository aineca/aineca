# SPDX-License-Identifier: GPL-3.0-or-later
"""Earlier certificates of a CA, which its revocation lists too.

The certificates replaced before this revision are found again in the audit
log, which keeps each one an update replaced.

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-17
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "earlier_ca_certificates",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "authority_id",
            sa.Integer(),
            sa.ForeignKey("certificate_authorities.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("issuer_id", sa.Integer(), sa.ForeignKey("certificate_authorities.id")),
        sa.Column("certificate", sa.LargeBinary(), nullable=False),
        sa.Column("fingerprint", sa.LargeBinary(32), nullable=False, unique=True),
        sa.Column("serial", sa.Text(), nullable=False),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "replaced", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index(
        "ix_earlier_ca_certificates_authority_id", "earlier_ca_certificates", ["authority_id"]
    )
    op.create_index(
        "ix_earlier_ca_certificates_issuer_id", "earlier_ca_certificates", ["issuer_id"]
    )
    op.create_index(
        "ix_certificate_authorities_public_key_sha256",
        "certificate_authorities",
        ["public_key_sha256"],
    )
    _recover()
    _revoke_twins()


def _recover() -> None:
    """Keep the certificates that updates replaced, as the audit log tells them."""
    bind = op.get_bind()
    authorities = {
        row.name: row
        for row in bind.execute(
            sa.text(
                "SELECT id, name, public_key_sha256, fingerprint, certificate"
                " FROM certificate_authorities"
            )
        )
    }
    known = {bytes(row.fingerprint) for row in authorities.values()}
    updates = bind.execute(
        sa.text(
            "SELECT time, details FROM audit_entries"
            " WHERE action = 'ca.update' AND imported_from IS NULL ORDER BY seq"
        )
    )
    for time, details in updates:
        try:
            before = details["before"]
            ca = authorities.get(details["name"])
            certificate = x509.load_pem_x509_certificate(before["certificate"].encode("ascii"))
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
        der = certificate.public_bytes(serialization.Encoding.DER)
        fingerprint = hashlib.sha256(der).digest()
        spki = certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        # Only a certificate of the same key, and each one once.
        if ca is None or hashlib.sha256(spki).digest() != bytes(ca.public_key_sha256):
            continue
        if fingerprint in known:
            continue
        known.add(fingerprint)
        issuer = authorities.get(before.get("issuer") or "")
        # A name may have been given again since: the signature tells.
        if issuer is not None and not _issued_by(certificate, bytes(issuer.certificate)):
            issuer = None
        bind.execute(
            sa.text(
                "INSERT INTO earlier_ca_certificates"
                " (authority_id, issuer_id, certificate, fingerprint, serial, not_after, replaced)"
                " VALUES (:ca, :issuer, :der, :fingerprint, :serial, :not_after, :replaced)"
            ),
            {
                "ca": ca.id,
                "issuer": issuer.id if issuer is not None else None,
                "der": der,
                "fingerprint": fingerprint,
                "serial": f"{certificate.serial_number:x}",
                "not_after": certificate.not_valid_after_utc,
                "replaced": time,
            },
        )


def _issued_by(certificate: x509.Certificate, issuer_der: bytes) -> bool:
    try:
        certificate.verify_directly_issued_by(x509.load_der_x509_certificate(issuer_der))
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def _revoke_twins() -> None:
    """Revoke the CAs that share a key revoked as compromised under another name."""
    op.execute(
        "UPDATE certificate_authorities AS twin"
        " SET revoked_at = condemned.revoked_at,"
        " revocation_reason = condemned.revocation_reason"
        " FROM certificate_authorities AS condemned"
        " WHERE twin.public_key_sha256 = condemned.public_key_sha256"
        " AND twin.id <> condemned.id AND twin.revoked_at IS NULL"
        " AND condemned.revocation_reason IN ('key_compromise', 'ca_compromise')"
    )


def downgrade() -> None:
    op.drop_index("ix_certificate_authorities_public_key_sha256", "certificate_authorities")
    op.drop_table("earlier_ca_certificates")
