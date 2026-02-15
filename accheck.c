#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <pwd.h>
#include <grp.h>
#include <errno.h>

// Helper to check permission bits in an ACL entry
int check_perm(acl_permset_t permset, acl_perm_t target) {
    return (acl_get_perm_np(permset, target) == 1);
}

// Helper to get all groups a user belongs to
int get_groups(const char *username, gid_t primary_gid, gid_t **groups, int *ngroups) {
    *ngroups = 0;
    int max_groups = 64;
    *groups = malloc(max_groups * sizeof(gid_t));

    // Get all groups (handling buffer resizing if needed)
    if (getgrouplist(username, primary_gid, *groups, ngroups) == -1) {
        *groups = realloc(*groups, *ngroups * sizeof(gid_t));
        getgrouplist(username, primary_gid, *groups, ngroups);
    }
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <username> <read|write|execute> <filepath>\n", argv[0]);
        return 1;
    }

    const char *username = argv[1];
    const char *mode_str = argv[2];
    const char *path = argv[3];

    // FIX: Strict string comparison (No spaces)
    int needed_val = 0;
    if (strcmp(mode_str, "read") == 0) needed_val = 4;
    else if (strcmp(mode_str, "write") == 0) needed_val = 2;
    else if (strcmp(mode_str, "execute") == 0) needed_val = 1;
    else {
        fprintf(stderr, "Invalid mode. Use: read, write, execute\n");
        return 1;
    }

    struct passwd *pwd = getpwnam(username);
    if (!pwd) { perror("User not found"); return 1; }
    uid_t uid = pwd->pw_uid;
    gid_t gid = pwd->pw_gid;

    struct stat st;
    if (stat(path, &st) != 0) { perror("stat failed"); return 1; }

    acl_t acl = acl_get_file(path, ACL_TYPE_ACCESS);
    if (!acl) { perror("acl_get_file failed (Ensure ACLs are enabled)"); return 1; }

    int is_owner = (uid == st.st_uid);
    int found_specific_user = 0;
    int found_group_match = 0;
    
    int user_obj_perm = 0;
    int named_user_perm = 0;
    int group_accum_perm = 0; // Union of permissions for all matching groups
    int other_perm = 0;
    int mask_perm = 7; 
    int has_mask = 0;

    acl_entry_t entry;
    int entry_id = ACL_FIRST_ENTRY;

    while (acl_get_entry(acl, entry_id, &entry) == 1) {
        entry_id = ACL_NEXT_ENTRY;
        acl_tag_t tag;
        acl_get_tag_type(entry, &tag);
        acl_permset_t perms;
        acl_get_permset(entry, &perms);
        
        int current_perm_val = 0;
        if (check_perm(perms, ACL_READ)) current_perm_val |= 4;
        if (check_perm(perms, ACL_WRITE)) current_perm_val |= 2;
        if (check_perm(perms, ACL_EXECUTE)) current_perm_val |= 1;

        if (tag == ACL_USER_OBJ) {
            user_obj_perm = current_perm_val;
        } 
        else if (tag == ACL_USER) {
            uid_t *entry_uid = (uid_t *)acl_get_qualifier(entry);
            if (*entry_uid == uid) {
                found_specific_user = 1;
                named_user_perm = current_perm_val;
            }
            acl_free(entry_uid);
        }
        else if (tag == ACL_GROUP_OBJ) {
            gid_t *groups; int ngroups;
            get_groups(username, gid, &groups, &ngroups);
            for(int i=0; i<ngroups; i++) {
                if (groups[i] == st.st_gid) { // If user is in the Owning Group
                    found_group_match = 1;
                    group_accum_perm |= current_perm_val;
                }
            }
            free(groups);
        }
        else if (tag == ACL_GROUP) {
            gid_t *entry_gid = (gid_t *)acl_get_qualifier(entry);
            gid_t *groups; int ngroups;
            get_groups(username, gid, &groups, &ngroups);
            for(int i=0; i<ngroups; i++) {
                if (groups[i] == *entry_gid) { // If user is in this Named Group
                    found_group_match = 1;
                    group_accum_perm |= current_perm_val;
                }
            }
            free(groups);
            acl_free(entry_gid);
        }
        else if (tag == ACL_MASK) {
            has_mask = 1;
            mask_perm = current_perm_val;
        }
        else if (tag == ACL_OTHER) {
            other_perm = current_perm_val;
        }
    }
    acl_free(acl);

    int final_perm = 0;

    // Strict Priority Logic: Owner -> Named User -> Groups -> Other
    if (is_owner) {
        final_perm = user_obj_perm;
    } 
    else if (found_specific_user) {
        final_perm = named_user_perm;
        if (has_mask) final_perm &= mask_perm; 
    }
    else if (found_group_match) {
        final_perm = group_accum_perm;
        if (has_mask) final_perm &= mask_perm;
    }
    else {
        final_perm = other_perm;
    }

    if ((final_perm & needed_val) == needed_val) printf("allowed\n");
    else printf("denied\n");

    return 0;
}