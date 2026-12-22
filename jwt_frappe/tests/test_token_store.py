"""Explicit access tokens take precedence over resumed browser sessions."""

from unittest.mock import MagicMock, patch

import frappe
from frappe.tests import UnitTestCase

from jwt_frappe.utils import token_store


class TestTokenSessionIdentity(UnitTestCase):

	def setUp(self):
		self.frappe = MagicMock()
		self.frappe.AuthenticationError = frappe.AuthenticationError
		self.frappe._.side_effect = lambda message: message
		self.frappe.session.user = "Administrator"
		self.frappe.get_request_header.return_value = "owner-access-token"
		self.frappe.local.form_dict = {"sid": "browser-session", "customer_name": "Branch"}
		self.frappe.form_dict = self.frappe.local.form_dict
		self.frappe.db.get_value.return_value = 1
		self.frappe.set_user.side_effect = self.set_user
		self.enterContext(patch.object(token_store, "frappe", self.frappe))
		self.load = self.enterContext(patch.object(
			token_store, "_load_cached_session", return_value={"user": "owner@example.com"},
		))
		self.cookies = self.enterContext(patch("jwt_frappe._install_jwt_cookie_manager"))

	def set_user(self, user):
		self.frappe.session.user = user
		self.frappe.local.form_dict = {}

	def test_token_identity_overrides_existing_session_for_supported_headers(self):
		for existing_user in ("Guest", "Administrator", "another-owner@example.com"):
			for header in ("owner-access-token", "token owner-access-token", "Bearer owner-access-token"):
				with self.subTest(existing_user=existing_user, header=header):
					self.frappe.session.user = existing_user
					self.frappe.get_request_header.return_value = header
					payload = {"sid": "browser-session", "customer_name": "Branch"}
					self.frappe.form_dict = self.frappe.local.form_dict = payload
					token_store.validate_cached_token()
					self.assertEqual(self.frappe.session.user, "owner@example.com")
					self.assertNotIn("sid", payload)
					self.assertIs(self.frappe.local.form_dict, payload)
					self.assertEqual(payload["customer_name"], "Branch")
					self.assertEqual(payload["_jwt_user"], "owner@example.com")
		self.assertEqual(self.load.call_count, 9)
		self.assertEqual(self.cookies.call_count, 9)
		self.assertTrue(self.frappe.flags.jwt)

	def test_requests_without_access_tokens_keep_the_existing_session(self):
		self.frappe.get_request_header.return_value = ""
		self.frappe.form_dict = {}
		self.frappe.local.request = None
		token_store.validate_cached_token()
		self.assertEqual(self.frappe.session.user, "Administrator")
		self.load.assert_not_called()
		self.frappe.set_user.assert_not_called()

	def test_invalid_or_expired_token_cannot_fall_back_to_browser_session(self):
		self.load.return_value = None
		with self.assertRaises(frappe.AuthenticationError):
			token_store.validate_cached_token()
		self.frappe.set_user.assert_not_called()
		self.cookies.assert_not_called()

	def test_token_without_a_user_cannot_fall_back_to_browser_session(self):
		self.load.return_value = {"issued_at": "2026-12-22"}
		with self.assertRaises(frappe.AuthenticationError):
			token_store.validate_cached_token()
		self.frappe.set_user.assert_not_called()

	def test_disabled_token_user_cannot_fall_back_to_browser_session(self):
		self.frappe.db.get_value.return_value = 0
		with self.assertRaises(frappe.AuthenticationError):
			token_store.validate_cached_token()
		self.frappe.set_user.assert_not_called()
