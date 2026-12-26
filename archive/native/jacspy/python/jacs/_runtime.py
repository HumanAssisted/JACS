import json
import logging

from .types import JacsError

logger = logging.getLogger("jacs")


class EphemeralAgentAdapter:
    """Adapter that wraps a native SimpleAgent to match the JacsAgent interface."""

    def __init__(self, native_agent):
        self._native = native_agent

    def sign_string(self, data):
        return self._native.sign_string(data)

    def verify_agent(self, agentfile=None):
        result = self._native.verify_self()
        if result.get("valid") is not True:
            errors = result.get("errors", [])
            raise RuntimeError(f"Agent verification failed: {errors}")
        return True

    def create_document(
        self,
        document_string,
        custom_schema=None,
        outputfilename=None,
        no_save=None,
        attachments=None,
        embed=None,
    ):
        if attachments:
            result = self._native.sign_file(attachments, embed or False)
        else:
            data = json.loads(document_string)
            result = self._native.sign_message(data)
        return result.get("raw", "")

    @staticmethod
    def _unwrap_jacs_payload(data):
        if not isinstance(data, dict):
            return data
        if "jacs_payload" in data:
            return data.get("jacs_payload")
        jacs_document = data.get("jacsDocument")
        if isinstance(jacs_document, dict) and "jacs_payload" in jacs_document:
            return jacs_document.get("jacs_payload")
        payload = data.get("payload")
        if isinstance(payload, dict) and "jacs_payload" in payload:
            return payload.get("jacs_payload")
        return data

    def sign_request(self, payload):
        result = self._native.sign_message({"jacs_payload": payload})
        if isinstance(result, str):
            return result
        if isinstance(result, dict):
            raw = result.get("raw") or result.get("raw_json")
            if isinstance(raw, str):
                return raw
        raise RuntimeError("Ephemeral sign_request returned an unexpected result shape")

    def verify_response(self, document_string):
        result = self._native.verify(document_string)
        if not isinstance(result, dict):
            raise RuntimeError(
                "Ephemeral verify_response returned an unexpected result shape"
            )
        if result.get("valid") is not True:
            errors = result.get("errors")
            if isinstance(errors, list) and errors:
                message = "; ".join(str(e) for e in errors)
            elif errors:
                message = str(errors)
            else:
                message = "signature verification failed"
            raise RuntimeError(message)
        return self._unwrap_jacs_payload(result.get("data"))

    def verify_response_with_agent_id(self, document_string):
        result = self._native.verify(document_string)
        if not isinstance(result, dict):
            raise RuntimeError(
                "Ephemeral verify_response returned an unexpected result shape"
            )
        if result.get("valid") is not True:
            errors = result.get("errors")
            if isinstance(errors, list) and errors:
                message = "; ".join(str(error) for error in errors)
            elif errors:
                message = str(errors)
            else:
                message = "signature verification failed"
            raise RuntimeError(message)
        signer_id = result.get("signer_id")
        if not isinstance(signer_id, str) or not signer_id:
            raise RuntimeError("Ephemeral verification omitted the signer identity")
        return signer_id, self._unwrap_jacs_payload(result.get("data"))

    def verify_document(self, document_string):
        result = self._native.verify(document_string)
        return result.get("valid") is True

    def get_agent_json(self):
        return self._native.export_agent()

    def update_agent(self, new_agent_string):
        raise JacsError(
            "update_agent() is not supported on ephemeral agents. "
            "Use jacs.create() or jacs.load() for a persistent agent."
        )

    def update_document(
        self,
        document_key,
        new_document_string,
        attachments=None,
        embed=None,
    ):
        raise JacsError(
            "update_document() is not supported on ephemeral agents. "
            "Use jacs.create() or jacs.load() for a persistent agent."
        )

    def create_agreement(
        self,
        document_string,
        agentids,
        question=None,
        context=None,
        agreement_fieldname=None,
    ):
        raise JacsError(
            "create_agreement() is not supported on ephemeral agents. "
            "Use jacs.create() or jacs.load() for a persistent agent."
        )

    def sign_agreement(self, document_string, agreement_fieldname=None):
        raise JacsError(
            "sign_agreement() is not supported on ephemeral agents. "
            "Use jacs.create() or jacs.load() for a persistent agent."
        )

    def check_agreement(self, document_string, agreement_fieldname=None):
        raise JacsError(
            "check_agreement() is not supported on ephemeral agents. "
            "Use jacs.create() or jacs.load() for a persistent agent."
        )

    def verify_document_by_id(self, document_id):
        result = self._native.verify_by_id(document_id)
        return result.get("valid") is True

    def reencrypt_key(self, old_password, new_password):
        return self._native.reencrypt_key(old_password, new_password)

    def forget_unlocked_key(self):
        """An ephemeral agent has its key only in memory: nothing to forget."""
        self._native.forget_unlocked_key()

    def set_keep_key_unlocked(self, keep):
        self._native.set_keep_key_unlocked(keep)

    def diagnostics(self):
        return json.dumps(
            {"agent_loaded": True, "ephemeral": True, "private_key_in_memory": True}
        )

    def get_public_key_pem(self):
        return self._native.get_public_key_pem()

    def get_setup_instructions(self, domain, ttl=3600):
        return self._native.get_setup_instructions(domain, ttl)

    def get_well_known_json(self):
        return self._native.get_well_known_json()

    def create_attestation(self, params_json):
        return self._native.create_attestation(params_json)

    def verify_attestation(self, document_key):
        return self._native.verify_attestation(document_key)

    def verify_attestation_full(self, document_key):
        return self._native.verify_attestation_full(document_key)

    def lift_to_attestation(self, signed_doc_json, claims_json):
        return self._native.lift_to_attestation(signed_doc_json, claims_json)

    def export_attestation_dsse(self, attestation_json):
        return self._native.export_dsse(attestation_json)

    def to_yaml(self, json_str):
        return self._native.to_yaml(json_str)

    def from_yaml(self, yaml_str):
        return self._native.from_yaml(yaml_str)

    def to_html(self, json_str):
        return self._native.to_html(json_str)

    def from_html(self, html_str):
        return self._native.from_html(html_str)

    def verify_yaml(self, yaml_str):
        return self._native.verify_yaml(yaml_str)

    # ------------------------------------------------------------------
    # Inline text + media (Task 10 — PRD §3.1 / §3.2).
    # Delegate directly to the native SimpleAgent which has the methods.
    # ------------------------------------------------------------------

    def sign_text_file(self, file_path, *, no_backup=False):
        return self._native.sign_text_file(file_path, no_backup=no_backup)

    def sign_text(self, file_path, *, no_backup=False):
        return self._native.sign_text(file_path, no_backup=no_backup)

    def verify_text_file(self, file_path, *, strict=False, key_dir=None):
        return self._native.verify_text_file(file_path, strict=strict, key_dir=key_dir)

    def verify_text(self, file_path, *, strict=False, key_dir=None):
        return self._native.verify_text(file_path, strict=strict, key_dir=key_dir)

    def sign_image(
        self,
        input_path,
        output_path,
        *,
        robust=False,
        format=None,
        refuse_overwrite=False,
    ):
        return self._native.sign_image(
            input_path,
            output_path,
            robust=robust,
            format=format,
            refuse_overwrite=refuse_overwrite,
        )

    def verify_image(self, file_path, *, strict=False, key_dir=None, robust=False):
        return self._native.verify_image(
            file_path, strict=strict, key_dir=key_dir, robust=robust
        )

    def extract_media_signature(self, file_path, *, raw_payload=False):
        return self._native.extract_media_signature(file_path, raw_payload=raw_payload)
