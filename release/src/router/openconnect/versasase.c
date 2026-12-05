#include <config.h>

#include "openconnect-internal.h"

#include <libxml/parser.h>
#include <libxml/tree.h>

static xmlNode *versa_child(xmlNode *node, const char *name)
{
	for (node = xmlFirstElementChild(node); node; node = xmlNextElementSibling(node)) {
		if (!xmlStrcmp(node->name, (const xmlChar *)name))
			return node;
	}
	return NULL;
}

static char *versa_text(xmlNode *node, const char *name)
{
	xmlNode *child;
	char *text;

	child = versa_child(node, name);
	if (!child)
		return NULL;
	text = (char *)xmlNodeGetContent(child);
	return text ? strdup(text) : NULL;
}

static int versa_http_get(struct openconnect_info *vpninfo,
			 const char *action, const char *enterprise,
			 const char *username, const char *password,
			 struct oc_text_buf *body)
{
	struct oc_text_buf *request;
	struct oc_text_buf *auth;
	char *basic = NULL;
	int ret;

	if (openconnect_open_https(vpninfo))
		return -EIO;

	request = buf_alloc();
	buf_append(request, "GET /secure-access/services/gateway?action=");
	buf_append_urlencoded(request, action);
	if (enterprise && *enterprise) {
		buf_append(request, "&ent_name=");
		buf_append_urlencoded(request, enterprise);
	}
	if (username && *username) {
		buf_append(request, "&username=");
		buf_append_urlencoded(request, username);
		buf_append(request, "&eap_id=");
		buf_append_urlencoded(request, username);
		buf_append(request, "&eap_id_version=1");
	}
	buf_append(request, "&os_type=Linux&os_version=Linux&client_version=ASUSWRT&api_version=2 HTTP/1.1\r\n");

	buf_append(request, "Host: %s", vpninfo->hostname);
	if (vpninfo->port != 443)
		buf_append(request, ":%d", vpninfo->port);
	buf_append(request, "\r\n");
	buf_append(request, "User-Agent: %s\r\n", vpninfo->useragent);
	buf_append(request, "Accept: application/xml,text/xml;q=0.9,*/*;q=0.8\r\n");

	if (!strcmp(action, "login") && username && password) {
		auth = buf_alloc();
		buf_append(auth, "%s:%s", username, password);
		if (buf_error(auth)) {
			ret = buf_free(auth);
			buf_free(request);
			return ret;
		}
		basic = openconnect_bin2base64("Basic ",
					       (const uint8_t *)auth->data, auth->pos);
		buf_free(auth);
		if (!basic)
			return buf_free(request) + -ENOMEM;
		buf_append(request, "Authorization: %s\r\n", basic);
	}

	buf_append(request, "Connection: keep-alive\r\n\r\n");
	free(basic);

	if (buf_error(request))
		return buf_free(request);

	ret = vpninfo->ssl_write(vpninfo, request->data, request->pos);
	if (ret != request->pos) {
		buf_free(request);
		return ret < 0 ? ret : -EIO;
	}
	buf_free(request);

	return process_http_response(vpninfo, 0, NULL, body);
}

static int versa_parse_action_status(struct oc_text_buf *body,
				     const char *action)
{
	xmlDoc *doc;
	xmlNode *root;
	xmlNode *node;
	char *code;
	int ret = 0;

	doc = xmlReadMemory(body->data, body->pos, NULL, NULL,
			    XML_PARSE_NONET | XML_PARSE_NOBLANKS);
	if (!doc)
		return -EINVAL;

	root = xmlDocGetRootElement(doc);
	if (!root || xmlStrcmp(root->name, (const xmlChar *)"versa-secure-access")) {
		xmlFreeDoc(doc);
		return -EINVAL;
	}

	node = versa_child(root, action);
	if (!node) {
		xmlFreeDoc(doc);
		return -ENOENT;
	}

	code = versa_text(node, "code");
	if (code) {
		if (!strcmp(action, "prelogin") &&
		    strcmp(code, "200") && strcmp(code, "401"))
			ret = -EPERM;
		else if (strcmp(action, "prelogin") && strcmp(code, "200"))
			ret = -EPERM;
		free(code);
	}

	xmlFreeDoc(doc);
	return ret;
}

static int versa_parse_xml(struct openconnect_info *vpninfo,
			   struct oc_text_buf *body,
			   char **cookie, char **tunnel_password)
{
	xmlDoc *doc;
	xmlNode *root;
	xmlNode *action;

	*cookie = NULL;
	*tunnel_password = NULL;

	doc = xmlReadMemory(body->data, body->pos, NULL, NULL,
			    XML_PARSE_NONET | XML_PARSE_NOBLANKS);
	if (!doc)
		return -EINVAL;

	root = xmlDocGetRootElement(doc);
	if (!root || xmlStrcmp(root->name, (const xmlChar *)"versa-secure-access")) {
		xmlFreeDoc(doc);
		return -EINVAL;
	}

	for (action = xmlFirstElementChild(root); action;
	     action = xmlNextElementSibling(action)) {
		char *value;
		value = versa_text(action, "cookie");
		if (value) {
			free(*cookie);
			*cookie = value;
		}
		value = versa_text(action, "tunnel-password");
		if (value) {
			free(*tunnel_password);
			*tunnel_password = value;
		}
	}

	xmlFreeDoc(doc);
	return (*cookie || *tunnel_password) ? 0 : -ENOENT;
}

int versasase_obtain_cookie(struct openconnect_info *vpninfo)
{
	struct oc_auth_form *form;
	struct oc_form_opt *username_opt;
	struct oc_form_opt *password_opt;
	struct oc_text_buf *body;
	char *username = NULL;
	char *password = NULL;
	char *cookie = NULL;
	char *tunnel_password = NULL;
	int ret;

	form = calloc(1, sizeof(*form));
	username_opt = calloc(1, sizeof(*username_opt));
	password_opt = calloc(1, sizeof(*password_opt));
	if (!form || !username_opt || !password_opt) {
		free(form);
		free(username_opt);
		free(password_opt);
		return -ENOMEM;
	}

	form->auth_id = strdup("Versa SASE");
	form->message = strdup("Enter Versa SASE credentials");
	form->opts = username_opt;
	username_opt->next = password_opt;
	username_opt->type = OC_FORM_OPT_TEXT;
	username_opt->name = strdup("username");
	username_opt->label = strdup("Username:");
	password_opt->type = OC_FORM_OPT_PASSWORD;
	password_opt->name = strdup("password");
	password_opt->label = strdup("Password:");
	if (!form->auth_id || !form->message || !username_opt->name ||
	    !username_opt->label || !password_opt->name || !password_opt->label) {
		free_auth_form(form);
		return -ENOMEM;
	}

	ret = process_auth_form(vpninfo, form);
	if (ret) {
		free_auth_form(form);
		return ret > 0 ? ret : -EPERM;
	}

	username = username_opt->_value;
	password = password_opt->_value;
	if (!username || !password) {
		free_auth_form(form);
		return -EINVAL;
	}

	body = buf_alloc();
	if (!body) {
		free_auth_form(form);
		return -ENOMEM;
	}

	ret = versa_http_get(vpninfo, "prelogin", vpninfo->authgroup,
			     username, NULL, body);
	if (ret < 0)
		goto out;

	ret = versa_parse_action_status(body, "prelogin");
	if (ret < 0)
		goto out;

	ret = versa_http_get(vpninfo, "login", vpninfo->authgroup,
			     username, password, body);
	if (ret < 0)
		goto out;

	ret = versa_parse_xml(vpninfo, body, &cookie, &tunnel_password);
	if (ret < 0)
		goto out;

	if (cookie) {
		free(vpninfo->cookie);
		vpninfo->cookie = strdup(cookie);
		if (!vpninfo->cookie) {
			ret = -ENOMEM;
			goto out;
		}
		http_add_cookie(vpninfo, "webvpn", cookie, 1);
	}

	ret = 0;

out:
	free(cookie);
	free(tunnel_password);
	buf_free(body);
	free_auth_form(form);
	return ret;
}