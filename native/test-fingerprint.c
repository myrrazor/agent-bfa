/* Build-time checks on Linux with the PAM development headers installed. */
#define main fingerprint_main
#include "fingerprint.c"
#undef main
#include <assert.h>

static bool accepts(const char *text)
{
    FILE *file = tmpfile();
    assert(file);
    assert(fputs(text, file) >= 0);
    rewind(file);
    bool result = policy_matches(file);
    fclose(file);
    return result;
}

int main(void)
{
    assert(accepts(policy));
    assert(!accepts("auth sufficient pam_permit.so\n"));
    assert(!accepts("auth include common-auth\n"));
    char extra[sizeof(policy) + 64];
    snprintf(extra, sizeof(extra), "%sauth optional pam_unix.so\n", policy);
    assert(!accepts(extra));
    struct pam_message message = {.msg_style = PAM_PROMPT_ECHO_OFF, .msg = "Password:"};
    const struct pam_message *pointer = &message;
    struct pam_response *response = NULL;
    assert(conversation(1, &pointer, &response, NULL) == PAM_CONV_ERR);
    message.msg_style = PAM_TEXT_INFO;
    assert(conversation(1, &pointer, &response, NULL) == PAM_SUCCESS);
    free(response);
    assert(!trusted_file("/tmp"));
    return 0;
}
