/* One unprivileged Linux-PAM fingerprint check for the current operator. */
#define _XOPEN_SOURCE 700
#include <limits.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef FPRINTD_MODULE
#error "Build with FPRINTD_MODULE set to the canonical pam_fprintd.so path"
#endif

#define CONFIG_DIR "/etc/actiongate/pam.d"
#define SERVICE "actiongate-fingerprint"
static const char policy[] = "auth requisite " FPRINTD_MODULE " max-tries=1 timeout=30\n";

static bool trusted_file(const char *path)
{
    char resolved[PATH_MAX];
    struct stat info;
    if (!realpath(path, resolved) || strcmp(path, resolved) != 0)
        return false;

    bool file = true;
    for (;;) {
        if (lstat(resolved, &info) != 0 || info.st_uid != 0 || (info.st_mode & 0022))
            return false;
        if (file ? !S_ISREG(info.st_mode) : !S_ISDIR(info.st_mode))
            return false;
        if (strcmp(resolved, "/") == 0)
            return true;
        char *slash = strrchr(resolved, '/');
        /* realpath returned an absolute path. Retain "/" for the final check. */
        if (slash == resolved)
            resolved[1] = '\0';
        else
            *slash = '\0';
        file = false;
    }
}

static bool policy_matches(FILE *stream)
{
    char content[sizeof(policy)];
    size_t length = fread(content, 1, sizeof(content), stream);
    return !ferror(stream) && length == sizeof(policy) - 1 &&
           memcmp(content, policy, length) == 0;
}

static bool valid_installation(void)
{
    const char *module = FPRINTD_MODULE;
    const char *basename = strrchr(module, '/');
    if (!basename || strcmp(basename, "/pam_fprintd.so") ||
        strspn(module, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./-") != strlen(module))
        return false;
    if (!trusted_file(module) || !trusted_file(CONFIG_DIR "/" SERVICE))
        return false;
    FILE *stream = fopen(CONFIG_DIR "/" SERVICE, "r");
    if (!stream)
        return false;
    bool valid = policy_matches(stream);
    fclose(stream);
    return valid;
}

static int conversation(int count, const struct pam_message **messages,
                        struct pam_response **responses, void *unused)
{
    (void)unused;
    if (count <= 0 || !messages || !responses)
        return PAM_CONV_ERR;
    for (int i = 0; i < count; ++i) {
        if (!messages[i] || (messages[i]->msg_style != PAM_TEXT_INFO &&
                             messages[i]->msg_style != PAM_ERROR_MSG))
            return PAM_CONV_ERR;
    }
    /* The operator already sees a fingerprint instruction on the review surface. */
    *responses = calloc((size_t)count, sizeof(**responses));
    return *responses ? PAM_SUCCESS : PAM_BUF_ERR;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--print-policy") == 0)
        return fputs(policy, stdout) == EOF ? EXIT_FAILURE : EXIT_SUCCESS;
    if (geteuid() == 0 || geteuid() != getuid() || getegid() != getgid() || !valid_installation())
        return EXIT_FAILURE;
    if (argc == 2 && strcmp(argv[1], "--check") == 0)
        return EXIT_SUCCESS;
    if (argc != 1)
        return EXIT_FAILURE;

    struct passwd *operator = getpwuid(geteuid());
    if (!operator || !operator->pw_name || !operator->pw_name[0])
        return EXIT_FAILURE;
    struct pam_conv conv = {.conv = conversation, .appdata_ptr = NULL};
    pam_handle_t *handle = NULL;
    int status = pam_start_confdir(SERVICE, operator->pw_name, &conv, CONFIG_DIR, &handle);
    if (status != PAM_SUCCESS)
        return EXIT_FAILURE;
    status = pam_authenticate(handle, PAM_DISALLOW_NULL_AUTHTOK);
    int closed = pam_end(handle, status);
    return status == PAM_SUCCESS && closed == PAM_SUCCESS ? EXIT_SUCCESS : EXIT_FAILURE;
}
