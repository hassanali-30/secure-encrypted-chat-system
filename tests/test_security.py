import base64
import os
import pickle
import unittest
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidTag

import project


class EncryptionTests(unittest.TestCase):
    def setUp(self):
        self.previous_key = os.environ.get("CHAT_SESSION_KEY")
        os.environ["CHAT_SESSION_KEY"] = base64.b64encode(b"T" * 32).decode("ascii")

    def tearDown(self):
        if self.previous_key is None:
            os.environ.pop("CHAT_SESSION_KEY", None)
        else:
            os.environ["CHAT_SESSION_KEY"] = self.previous_key

    def test_frames_use_unique_nonces_and_round_trip(self):
        first = project.encrypt_data(b"same message")
        second = project.encrypt_data(b"same message")
        self.assertNotEqual(first, second)
        self.assertEqual(project.decrypt_data(first), b"same message")

    def test_tampered_frame_is_rejected(self):
        encrypted = bytearray(project.encrypt_data(b"authenticated"))
        encrypted[-1] ^= 1
        with self.assertRaises(InvalidTag):
            project.decrypt_data(bytes(encrypted))

    def test_file_encryption_detects_tampering(self):
        key, nonce, encrypted = project.encrypt_file(b"evidence")
        self.assertEqual(project.decrypt_file(key, nonce, encrypted), b"evidence")
        damaged = bytearray(encrypted)
        damaged[0] ^= 1
        with self.assertRaises(InvalidTag):
            project.decrypt_file(key, nonce, bytes(damaged))


class MessageEncodingTests(unittest.TestCase):
    def test_text_and_file_messages_round_trip(self):
        self.assertEqual(
            project.decode_message(project.encode_message("TEXT", "hello")),
            ("TEXT", "hello"),
        )
        key, nonce, encrypted = project.encrypt_file(b"contents")
        decoded = project.decode_message(
            project.encode_message("FILE", ("report.txt", key, nonce, encrypted))
        )
        self.assertEqual(decoded[0], "FILE")
        self.assertEqual(project.decrypt_file(*decoded[1][1:]), b"contents")

    def test_legacy_pickle_payload_is_rejected_without_execution(self):
        payload = pickle.dumps(("TEXT", "hello"))
        with self.assertRaises(ValueError):
            project.decode_message(payload)

    def test_file_paths_are_reduced_to_a_safe_name(self):
        key, nonce, encrypted = project.encrypt_file(b"contents")
        encoded = project.encode_message("FILE", ("../../report.txt", key, nonce, encrypted))
        self.assertEqual(project.decode_message(encoded)[1][0], "report.txt")

    def test_user_configuration_rejects_missing_credentials(self):
        previous = os.environ.get("CHAT_USERS_JSON")
        os.environ["CHAT_USERS_JSON"] = '{"analyst": {"avatar": "A"}}'
        try:
            with self.assertRaises(ValueError):
                project.load_users()
        finally:
            if previous is None:
                os.environ.pop("CHAT_USERS_JSON", None)
            else:
                os.environ["CHAT_USERS_JSON"] = previous


class ConnectionSafetyTests(unittest.TestCase):
    def test_oversized_outbound_frame_is_rejected_before_send(self):
        connection = Mock()
        oversized = b"x" * (project.MAX_FRAME_SIZE + 1)

        with patch("project.encrypt_data", return_value=oversized):
            with self.assertRaisesRegex(ValueError, "maximum frame size"):
                project.send_secure(connection, b"message")

        connection.sendall.assert_not_called()

    def test_accepted_clients_receive_an_idle_timeout(self):
        connection = Mock()

        project.configure_client_socket(connection)

        connection.settimeout.assert_called_once_with(project.CLIENT_TIMEOUT)
        self.assertGreater(project.CLIENT_TIMEOUT, 0)


if __name__ == "__main__":
    unittest.main()
