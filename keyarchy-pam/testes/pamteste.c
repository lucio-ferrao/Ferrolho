/* Corre o auth de um serviço do PAM, como um ecrã de entrada: responde aos pedidos com a
 * palavra-passe dada (vazia por omissão) e mostra as mensagens. Uso: pamteste <serviço> <utilizador>
 * [palavra-passe]. Compila-se com: cc -o pamteste pamteste.c -lpam */
#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int conversa(int n, const struct pam_message **m, struct pam_response **r, void *dados) {
	struct pam_response *resp = calloc(n, sizeof(*resp));
	for (int i = 0; i < n; i++) {
		if (m[i]->msg_style == PAM_PROMPT_ECHO_OFF || m[i]->msg_style == PAM_PROMPT_ECHO_ON) {
			printf("[pergunta] %s\n", m[i]->msg);
			resp[i].resp = strdup((const char *)dados);
		} else {
			printf("[mensagem] %s\n", m[i]->msg);
		}
	}
	*r = resp;
	return PAM_SUCCESS;
}

int main(int argc, char **argv) {
	if (argc < 3) {
		fprintf(stderr, "uso: pamteste <serviço> <utilizador> [palavra-passe]\n");
		return 2;
	}
	struct pam_conv c = {conversa, argc > 3 ? argv[3] : ""};
	pam_handle_t *h;
	int e = pam_start(argv[1], argv[2], &c, &h);
	if (e != PAM_SUCCESS) {
		printf("pam_start: %d\n", e);
		return 1;
	}
	e = pam_authenticate(h, 0);
	printf("pam_authenticate: %s\n", pam_strerror(h, e));
	pam_end(h, e);
	return e == PAM_SUCCESS ? 0 : 1;
}
