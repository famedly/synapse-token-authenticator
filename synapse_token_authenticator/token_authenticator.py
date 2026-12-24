# Copyright (C) 2024 Famedly
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <http://www.gnu.org/licenses/>.
import logging
import re
from collections.abc import Awaitable, Callable
from http import HTTPStatus
from typing import Any

from jwcrypto import jwk, jwt
from jwcrypto.common import JWException, base64url_encode, json_decode
from jwcrypto.jwk import JWK, JWKSet
from synapse.api.errors import HttpResponseException, SynapseError
from synapse.module_api import JsonDict, LoginResponse, ModuleApi
from synapse.types import UserID
from twisted.internet import defer

from synapse_token_authenticator.config import TokenAuthenticatorConfig
from synapse_token_authenticator.http_auth import BasicAuth
from synapse_token_authenticator.resources.login_metadata import LoginMetadataResource
from synapse_token_authenticator.resources.metadata import MetadataResource
from synapse_token_authenticator.resources.public_key import PublicKeysResource
from synapse_token_authenticator.utils import (
    ClaimsMismatchError,
    all_list_elems_are_equal_return_the_elem,
    get_claim_from_validation,
    get_oidp_metadata,
    get_reconcile_claim_paths,
    get_reconciled_claim,
    get_user_type,
    validate_scopes,
)

logger = logging.getLogger(__name__)


class TokenAuthenticator:
    __version__ = "0.15.0"

    def __init__(self, config: TokenAuthenticatorConfig, module_api: ModuleApi):
        self.api = module_api

        auth_checkers: dict[tuple[str, tuple[str, ...]], Any] = {}

        self.config = config
        if self.config.jwt:
            if self.config.jwt.secret:
                # The url encoding method from the stdlib `base64` lib will encode correctly, but does not strip the
                # trailing `=` properly. The common version from `jwcrypto` lib does, and uses the `base64` version
                # under the hood. `jwcrypto` v1.6.2 introduced stricter checking for this. Use their function instead.
                k = {
                    "k": base64url_encode(self.config.jwt.secret.encode("utf-8")),
                    "kty": "oct",
                }
                self.key = jwk.JWK(**k)
            else:
                if self.config.jwt.keyfile:
                    with open(self.config.jwt.keyfile, "rb") as f:
                        self.key = jwk.JWK.from_pem(f.read())
            auth_checkers[("com.famedly.login.token", ("token",))] = self.check_jwt_auth

        if self.config.oidc:
            auth_checkers[("com.famedly.login.token.oidc", ("token",))] = (
                self.check_oidc_auth
            )

            self.api.register_web_resource(
                "/_famedly/login/com.famedly.login.token.oidc",
                LoginMetadataResource(self.config.oidc),
            )

        if self.config.oauth:
            known_types = self.api._hs.config.user_types.all_user_types
            for validation in (
                self.config.oauth.jwt_validation,
                self.config.oauth.introspection_validation,
            ):
                for user_type in validation.user_type_paths if validation else ():
                    if user_type not in known_types:
                        raise ValueError(
                            f"user_type_paths: Synapse has no user type '{user_type}', only {known_types}"
                        )

            if self.config.oauth.expose_metadata_resource:
                resource_name = self.config.oauth.expose_metadata_resource["name"]
                self.api.register_web_resource(
                    f"/_famedly/login/{resource_name}",
                    MetadataResource(self.config.oauth.expose_metadata_resource),
                )

            auth_checkers[("com.famedly.login.token.oauth", ("token",))] = (
                self.check_oauth
            )

        if self.config.epa:
            if self.config.epa.expose_metadata_resource:
                resource_name = self.config.epa.expose_metadata_resource["name"]
                self.api.register_web_resource(
                    f"/_famedly/login/{resource_name}",
                    MetadataResource(self.config.epa.expose_metadata_resource),
                )

            # Registers the encryption public keys
            keys = JWKSet()

            # enc_jwk and enc_jwk_file are both optional fields but either one must set.
            # If enc_jwk is empty, the model resolves it from enc_jwk_file. So enc_jwk
            # cannot be empty. This assert is to resolve mypy error.
            assert self.config.epa.enc_jwk is not None
            keys.add(self.config.epa.enc_jwk)
            self.api.register_web_resource(
                self.config.epa.enc_jwks_endpoint, PublicKeysResource(keys)
            )

            auth_checkers[("com.famedly.login.token.epa", ("token",))] = self.check_epa

        self.api.register_password_auth_provider_callbacks(auth_checkers=auth_checkers)

    def _acquire_token_data(
        self, login_type: str, expected: str, login_dict: JsonDict
    ) -> str | None:
        logger.info("Receiving auth request")
        if login_type != expected:
            logger.info("Wrong login type")
            return None
        if "token" not in login_dict:
            logger.info("Missing token")
            return None
        return login_dict["token"]

    def _verify_jwt(
        self,
        token: str,
        key: JWKSet | JWK | None,
        check_claims: dict | None = None,
        algs: list[str] | None = None,
        expected_type: str | None = None,
    ) -> jwt.JWT | None:
        if not key or not isinstance(key, (JWKSet, JWK)):
            logger.info("Invalid key type %s", type(key))
            return None
        try:
            return jwt.JWT(
                jwt=token,
                key=key,
                check_claims=check_claims,
                algs=algs,
                expected_type=expected_type,
            )
        except ValueError as e:
            logger.info("Unrecognized token %s", e)
            return None
        except JWException as e:
            logger.info("Invalid token %s", e)
            return None
        except TypeError as e:
            logger.info("Invalid token type %s", e)
            return None

    def _localpart_from_username(
        self, username: str, username_type: str | None
    ) -> str | None:
        if username_type == "localpart":
            return username
        if username_type == "fq_uid":
            return UserID.from_string(username).localpart
        if username_type == "user_id":
            return UserID.from_string(
                self.api.get_qualified_user_id(username)
            ).localpart
        return None

    def _fq_uid_from_username(
        self, username: str, username_type: str | None
    ) -> str | None:
        if username_type == "fq_uid":
            return username
        if username_type == "user_id":
            return self.api.get_qualified_user_id(username)
        if username_type == "localpart":
            return self.api.get_qualified_user_id(username)
        return None

    async def check_jwt_auth(
        self, username: str, login_type: str, login_dict: JsonDict
    ) -> tuple[str, Callable[[LoginResponse], Awaitable[None]] | None] | None:
        if not self.config.jwt:
            return None
        jwt_config = self.config.jwt
        token_data = self._acquire_token_data(
            login_type, "com.famedly.login.token", login_dict
        )
        if token_data is None:
            return None

        check_claims: dict = {}
        if jwt_config.require_expiry:
            check_claims["exp"] = None

        token = self._verify_jwt(
            token=token_data,
            key=self.key,
            check_claims=check_claims,
            algs=[jwt_config.algorithm],
        )
        if token is None:
            return None

        payload = json_decode(token.claims)
        if "sub" not in payload:
            logger.info("Missing user_id field")
            return None
        token_user_id_or_localpart = payload["sub"]
        if not isinstance(token_user_id_or_localpart, str):
            logger.info("user_id isn't a string")
            return None

        token_user_id_str = self.api.get_qualified_user_id(token_user_id_or_localpart)
        user_id_str = self.api.get_qualified_user_id(username)
        user_id = UserID.from_string(user_id_str)

        # checking whether required UUID contained in case of chatbox mode
        if (
            "type" in payload
            and payload["type"] == "chatbox"
            and not re.search(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-5][0-9a-f]{3}-[089ab][0-9a-f]{3}-[0-9a-f]{12}$",
                user_id.localpart,
            )
        ):
            logger.info("user_id does not end with a UUID even though in chatbox mode")
            return None

        if user_id.domain != self.api.server_name:
            logger.info("user_id isn't for our homeserver")
            return None

        if user_id_str != token_user_id_str:
            logger.info("Non-matching user")
            return None

        user_exists = await self.api.check_user_exists(user_id_str)
        if not user_exists and not jwt_config.allow_registration:
            logger.info("User doesn't exist and registration is disabled")
            return None

        if not user_exists:
            logger.info("User doesn't exist, registering them...")
            await self.api.register_user(
                user_id.localpart, admin=payload.get("admin", False)
            )

        if "admin" in payload:
            await self.api.set_user_admin(user_id_str, payload["admin"])

        if "displayname" in payload:
            await self.api.set_displayname(
                user_id=user_id,
                new_displayname=payload["displayname"],
            )

        logger.info("All done and valid, logging in!")
        return (user_id_str, None)

    async def check_oidc_auth(
        self, username: str, login_type: str, login_dict: JsonDict
    ) -> tuple[str, Callable[[LoginResponse], Awaitable[None]] | None] | None:
        token_data = self._acquire_token_data(
            login_type, "com.famedly.login.token.oidc", login_dict
        )
        if token_data is None:
            return None

        client = self.api._hs.get_proxied_http_client()
        if not self.config.oidc:
            return None
        oidc_config = self.config.oidc
        oidc_metadata = await get_oidp_metadata(oidc_config.issuer, client)

        # Further validation using token introspection
        data = {
            "token": token_data,
            "token_type_hint": "access_token",
            "scope": "openid",
        }

        try:
            introspection_resp = await client.post_urlencoded_get_json(
                oidc_metadata.introspection_endpoint,
                data,
                headers=BasicAuth(
                    username=oidc_config.client_id, password=oidc_config.client_secret
                ).header_map(),
            )
        except HttpResponseException as e:
            if e.code == HTTPStatus.UNAUTHORIZED:
                logger.info("User's access token is invalid")
                return None
            raise

        if not introspection_resp["active"]:
            logger.info("User is not active")
            return None

        allowed_roles = ["User", "OrgAdmin"]

        if not any(
            role in allowed_roles
            for role in introspection_resp[
                f"urn:zitadel:iam:org:project:{oidc_config.project_id}:roles"
            ]
        ):
            logger.info("User does not have a role in this project")
            return None

        if introspection_resp["iss"] != oidc_metadata.issuer:
            logger.info("Token issuer does not match: %s", introspection_resp["iss"])
            return None

        if (
            oidc_config.allowed_client_ids is not None
            and introspection_resp["client_id"] not in oidc_config.allowed_client_ids
        ):
            logger.info(
                "Client %s is not in the list of allowed clients",
                introspection_resp["client_id"],
            )
            return None

        # Checking if the user's localpart matches
        user_id_str = self.api.get_qualified_user_id(username)
        user_id = UserID.from_string(user_id_str)

        if introspection_resp["localpart"] != user_id.localpart:
            logger.info("The provided username is incorrect")
            return None

        user_exists = await self.api.check_user_exists(user_id_str)
        if not user_exists and not oidc_config.allow_registration:
            logger.info("User doesn't exist and registration is disabled")
            return None

        if not user_exists:
            logger.info("User doesn't exist, registering it...")
            await self.api.register_user(user_id.localpart)

        logger.info("All done and valid, logging in!")
        return (user_id_str, None)

    async def check_oauth(
        self, username: str, login_type: str, login_dict: JsonDict
    ) -> tuple[str, Callable[[LoginResponse], Awaitable[None]] | None] | None:
        if not self.config.oauth:
            return None
        oauth_config = self.config.oauth
        token_data = self._acquire_token_data(
            login_type, "com.famedly.login.token.oauth", login_dict
        )
        if token_data is None:
            return None

        client = self.api._hs.get_proxied_http_client()

        jwt_claims = {}

        if oauth_config.jwt_validation is not None:
            check_claims: dict = {}
            if oauth_config.jwt_validation.require_expiry:
                check_claims["exp"] = None
            if oauth_config.jwt_validation.jwks_endpoint:
                jwks_json = await client.get_raw(
                    oauth_config.jwt_validation.jwks_endpoint,
                )
                oauth_config.jwt_validation.jwk_set = JWKSet.from_json(jwks_json)

            token = self._verify_jwt(
                token=token_data,
                key=oauth_config.jwt_validation.jwk_set,
                check_claims=check_claims,
            )
            if token is None:
                return None

            jwt_claims = json_decode(token.claims)

            if oauth_config.jwt_validation.required_scopes:
                provided_scope = jwt_claims.get("scope")
                if not isinstance(provided_scope, str):
                    logger.info("Token missing scope claim")
                    return None

                if not validate_scopes(
                    oauth_config.jwt_validation.required_scopes, provided_scope
                ):
                    logger.info("Token scope validation failed")
                    return None

            if not oauth_config.jwt_validation.validator.validate(jwt_claims):
                logger.info("Token claims validation failed")
                return None

        introspection_claims = {}

        if oauth_config.introspection_validation is not None:
            try:
                introspection_claims = await client.post_urlencoded_get_json(
                    oauth_config.introspection_validation.endpoint,
                    {"token": token_data},
                    headers=oauth_config.introspection_validation.auth.header_map(),
                )
            except HttpResponseException as e:
                if e.code == HTTPStatus.UNAUTHORIZED:
                    logger.info("Introspection auth failed")
                    return None
                raise

            if oauth_config.introspection_validation.required_scopes:
                provided_scope = introspection_claims.get("scope")
                if not isinstance(provided_scope, str):
                    logger.info("Token missing scope claim")
                    return None

                if not validate_scopes(
                    oauth_config.introspection_validation.required_scopes,
                    provided_scope,
                ):
                    logger.info("Token scope validation failed")
                    return None

            if not oauth_config.introspection_validation.validator.validate(
                introspection_claims
            ):
                logger.info("Introspection response validation failed for a token")
                return None

        # This is where the localpart and fully qualified user id are resolved. A username is provided from Synapse
        # during the call to this function. This username can be a localpart directly or a fully qualified mxid.
        #
        # Our job is to extract what the provided username is, compare that it matches either the jwt claim or the
        # introspection claim(and both if they are provided), raise if it doesn't and pass the localpart and fully
        # qualified bits on to the next section.

        try:
            if oauth_config.should_use_alternative_fq_uids():
                # This is included in the try block as an improperly formatted username can raise a SynapseError
                username_fq_uid = self.api.get_qualified_user_id(username)

                # The scope is currently only to resolve to a fully qualified user id(mxid). Ignore the localpart bits,
                # set this to None, and it will be resolved further down.
                localpart = None

                # This can raise an TypeError(if the list in the claim we are searching for was not a list), or a
                # ClaimMismatchError if the data is not found in an existing list. If the list just did not exist, it is
                # a None.
                fully_qualified_uid = oauth_config.search_claims_for_alternative_fq_uid(
                    username_fq_uid, jwt_claims, introspection_claims
                )

            else:
                username_type = oauth_config.username_type
                # get localpart from each source
                jwt_localpart = get_claim_from_validation(
                    jwt_claims, oauth_config.jwt_validation, "localpart_path"
                )
                introspection_localpart = get_claim_from_validation(
                    introspection_claims,
                    oauth_config.introspection_validation,
                    "localpart_path",
                )
                username_localpart = self._localpart_from_username(
                    username, username_type
                )
                # reconcile localpart from different sources
                localpart = all_list_elems_are_equal_return_the_elem(
                    [
                        jwt_localpart,
                        introspection_localpart,
                        username_localpart,
                    ]
                )
                # get fq_uid from each source
                jwt_fq_uid = get_claim_from_validation(
                    jwt_claims, oauth_config.jwt_validation, "fq_uid_path"
                )
                introspection_fq_uid = get_claim_from_validation(
                    introspection_claims,
                    oauth_config.introspection_validation,
                    "fq_uid_path",
                )
                username_fq_uid = self._fq_uid_from_username(username, username_type)
                # reconcile fq_uid from different sources
                fully_qualified_uid = all_list_elems_are_equal_return_the_elem(
                    [
                        jwt_fq_uid,
                        introspection_fq_uid,
                        username_fq_uid,
                    ]
                )
                # A token must reference a user id itself. If neither token carries a
                # localpart or fully qualified user id, the reconciled value would be
                # sourced solely from the client-supplied username, which would let a
                # holder of any valid token authenticate as an arbitrary user.
                if (
                    jwt_localpart is None
                    and jwt_fq_uid is None
                    and introspection_localpart is None
                    and introspection_fq_uid is None
                ):
                    logger.info("Neither token references a user id")
                    return None

        except (TypeError, ClaimsMismatchError, SynapseError) as e:
            logger.info("%s", e)
            return None

        if localpart is None and fully_qualified_uid is None:
            logger.info("No user id was provided")
            return None

        if localpart is None:
            localpart = UserID.from_string(fully_qualified_uid).localpart

        if fully_qualified_uid is None:
            fully_qualified_uid = self.api.get_qualified_user_id(localpart)

        displayname = None
        try:
            if not oauth_config.should_use_alternative_fq_uids():
                # Always ignore the displayname when using alternative user ids. Otherwise, this user may look like a
                # new person every day!
                displayname = get_reconciled_claim(
                    jwt_claims,
                    introspection_claims,
                    oauth_config.jwt_validation,
                    oauth_config.introspection_validation,
                    "displayname_path",
                )
            admin = get_reconciled_claim(
                jwt_claims,
                introspection_claims,
                oauth_config.jwt_validation,
                oauth_config.introspection_validation,
                "admin_path",
            )
            user_type = all_list_elems_are_equal_return_the_elem(
                [
                    get_user_type(jwt_claims, oauth_config.jwt_validation),
                    get_user_type(
                        introspection_claims, oauth_config.introspection_validation
                    ),
                ]
            )
            email = get_reconciled_claim(
                jwt_claims,
                introspection_claims,
                oauth_config.jwt_validation,
                oauth_config.introspection_validation,
                "email_path",
            )
        except ClaimsMismatchError as e:
            logger.info("%s", e)
            return None

        try:
            external_id = get_reconcile_claim_paths(
                jwt_claims, introspection_claims, "sub"
            )
        except ClaimsMismatchError as e:
            logger.info(e)
            return None
        if not external_id:
            logger.info("Token is missing 'sub' claim")
            return None

        try:
            auth_provider = get_reconcile_claim_paths(
                jwt_claims, introspection_claims, "iss"
            )
        except ClaimsMismatchError as e:
            logger.info(e)
            return None
        if not auth_provider:
            logger.info("Token is missing 'iss' claim")
            return None

        user_exists = await self.api.check_user_exists(fully_qualified_uid)

        if not user_exists and not oauth_config.registration_enabled:
            logger.info("User doesn't exist and registration is disabled")
            return None

        if not user_exists:
            logger.info("User doesn't exist, registering them...")
            if oauth_config.notify_on_registration:
                try:
                    await client.post_json_get_json(
                        oauth_config.notify_on_registration.url,
                        {
                            "localpart": localpart,
                            "fully_qualified_uid": fully_qualified_uid,
                            "displayname": displayname,
                        },
                        headers=oauth_config.notify_on_registration.auth.header_map(),
                    )
                except ValueError:
                    pass
                except HttpResponseException as e:
                    logger.info(e)
                    if oauth_config.notify_on_registration.interrupt_on_error:
                        return None

            if user_type:
                # The module API's register_user takes no type, and a type set later
                # leaves an account that is now `support` in the user directory.
                registration = self.api._hs.get_registration_handler()
                user_id = await registration.register_user(
                    localpart=localpart,
                    admin=bool(admin),
                    user_type=user_type,
                )
            else:
                user_id = await self.api.register_user(localpart, admin=bool(admin))
            logger.debug(
                "User '%s' created as '{%s}'",
                localpart,
                "Admin" if bool(admin) else "User",
            )

            if email:
                await self._add_user_email(user_id, email)
                logger.debug("Added the email for the user '%s'", localpart)

            await self.api.record_user_external_id(
                auth_provider_id=auth_provider,
                remote_user_id=external_id,
                registered_user_id=user_id,
            )

            logger.info("Registered user %s (%s)", localpart, displayname)

        if oauth_config.check_external_id and user_exists:
            external_ids = await self._get_external_id(fully_qualified_uid)
            if (
                len(external_ids) > 0
                and (auth_provider, external_id) not in external_ids
            ):
                logger.info("User didn't pass on the external id check")
                logger.debug(
                    "The external_id '%s' and auth_provider '%s' don't match any of the user's stored external ids",
                    external_id,
                    auth_provider,
                )
                return None

        if displayname:
            target_user = UserID.from_string(fully_qualified_uid)
            await self.api.set_displayname(
                user_id=target_user,
                new_displayname=displayname,
            )

        logger.info("All done and valid, logging in!")
        return (fully_qualified_uid, None)

    async def check_epa(
        self, _username: str, login_type: str, login_dict: JsonDict
    ) -> tuple[str, Callable[[LoginResponse], Awaitable[None]] | None] | None:
        if not self.config.epa:
            return None
        epa_config = self.config.epa
        token_data = self._acquire_token_data(
            login_type, "com.famedly.login.token.epa", login_dict
        )
        if token_data is None:
            return None

        if epa_config.jwks_endpoint:
            client = self.api._hs.get_proxied_http_client()
            jwks_json = await client.get_raw(
                epa_config.jwks_endpoint,
            )
            epa_config.jwk_set = JWKSet.from_json(jwks_json)

        check_claims: dict = {
            "iss": epa_config.iss,
            "exp": None,
        }

        enc_token = self._verify_jwt(
            token=token_data, key=epa_config.enc_jwk, expected_type="JWE"
        )
        if enc_token is None:
            return None

        token = self._verify_jwt(
            token=enc_token.claims, key=epa_config.jwk_set, check_claims=check_claims
        )
        if token is None:
            return None

        jwt_header = json_decode(token.header)
        if "typ" not in jwt_header:
            logger.info("Token missing 'typ' in the header")
            return None
        if jwt_header["typ"] not in ["at+jwt", "application/at+jwt"]:
            logger.info(
                "Token has the wrong 'typ' in the header. Only 'at+jwt' or 'application/at+jwt' are accepted"
            )
            return None
        if "alg" not in jwt_header or jwt_header["alg"] == "none":
            logger.info("Token can't be signed with algorithm 'none'")
            return None

        jwt_claims = json_decode(token.claims)
        if "jti" not in jwt_claims:
            logger.info("Missing 'jti' in claims")
            return None
        if "aud" not in jwt_claims:
            logger.info("Token missing 'aud' claim")
            return None
        if epa_config.resource_id != jwt_claims["aud"]:
            logger.info(
                "Token has the wrong 'aud'. The expected value is '%s'",
                epa_config.resource_id,
            )
            return None

        localpart = get_claim_from_validation(jwt_claims, epa_config, "localpart_path")
        displayname = get_claim_from_validation(
            jwt_claims, epa_config, "displayname_path"
        )

        if not localpart:
            logger.info("Missing localpart")
            return None

        if epa_config.lowercase_localpart:
            localpart = localpart.lower()

        if not epa_config.validator.validate(jwt_claims):
            logger.info("Token claims validation failed")
            return None

        fully_qualified_uid = self.api.get_qualified_user_id(localpart)

        user_exists = await self.api.check_user_exists(fully_qualified_uid)

        if not user_exists and not epa_config.registration_enabled:
            logger.info("User doesn't exist and registration is disabled")
            return None

        if not user_exists:
            logger.info("User doesn't exist, registering them...")
            await self.api.register_user(localpart)
            logger.info("User '%s' registered", localpart)

        if displayname:
            target_user = UserID.from_string(fully_qualified_uid)
            await self.api.set_displayname(
                user_id=target_user,
                new_displayname=displayname,
            )

        logger.info("All done and valid, logging in!")
        return (fully_qualified_uid, None)

    @staticmethod
    def parse_config(config: dict):
        return TokenAuthenticatorConfig(config)

    def _add_user_email(self, user_id, email) -> defer.Deferred:
        return defer.ensureDeferred(
            self.api._auth_handler.add_threepid(
                user_id, "email", email, self.api._hs.get_clock().time_msec()
            )
        )

    def _get_external_id(
        self, fully_qualified_uid: str
    ) -> defer.Deferred[list[tuple[str, str]]]:
        return defer.ensureDeferred(
            self.api._store.get_external_ids_by_user(fully_qualified_uid)
        )
