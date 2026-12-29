#define _GNU_SOURCE
#include "ephedrine.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Resolve every component beneath an already opened root. Image symlinks must
 * never redirect an offline file comparison into the analysis host. */
static int hash_beneath(const char *root, const char *path, char hex[65]) {
    int parent = eph_raw_openat(AT_FDCWD, root, O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if (parent < 0) return -errno;
    char *copy = strdup(path + 1);
    if (!copy) { close(parent); return -ENOMEM; }
    char *part = copy;
    int rc = -EINVAL;
    for (;;) {
        char *slash = strchr(part, '/');
        if (slash) *slash = 0;
        if (!*part || !strcmp(part,".") || !strcmp(part,"..")) break;
        int flags = O_RDONLY|O_NOFOLLOW|O_NONBLOCK;
        if (slash) flags |= O_DIRECTORY;
        int next = eph_raw_openat(parent,part,flags);
        if (next < 0) { rc=-errno; break; }
        close(parent);
        parent=next;
        if (!slash) { rc=eph_sha256_fd(parent,hex); break; }
        part=slash+1;
    }
    close(parent);
    free(copy);
    return rc;
}
static bool absolute_manifest_path(const char *path) {
    if (*path != '/' || !path[1] || strlen(path) > 4095) return false;
    const char *p=path+1;
    while (*p) {
        const char *end=strchr(p,'/');
        size_t n=end ? (size_t)(end-p) : strlen(p);
        if (!n || (n==1 && p[0]=='.') || (n==2 && p[0]=='.' && p[1]=='.')) return false;
        for (size_t i=0;i<n;i++) if ((unsigned char)p[i]<32 || (unsigned char)p[i]==127) return false;
        if (!end) break;
        p=end+1;
        if (!*p) return false;
    }
    return true;
}
static int run_baseline(const eph_ctx_t *ctx, eph_report_t *report, eph_detector_result_t *res) {
    eph_fmt(res->coverage,sizeof(res->coverage),"Pinned manifest regular files beneath selected filesystem root; no in-memory or package-signature verification");
    eph_fmt(res->source,sizeof(res->source),"%s",ctx->baseline_path);
    if (!ctx->baseline_path[0]) {
        res->status=!strcmp(ctx->detector_filter,"fi_file_baseline") ? EPH_STATUS_DEGRADED : EPH_STATUS_SKIPPED;
        eph_fmt(res->status_note,sizeof(res->status_note),"No file baseline selected");
        return 0;
    }
    char *raw=NULL;
    size_t size=0;
    int rc=eph_raw_read_file(ctx->baseline_path,&raw,&size);
    if (rc<0) return rc;
    char digest[65];
    eph_sha256_bytes(raw,size,digest);
    if (!ctx->baseline_digest[0] || strcasecmp(digest,ctx->baseline_digest)) {
        free(raw);
        res->status=EPH_STATUS_DEGRADED;
        eph_fmt(res->verification,sizeof(res->verification),"baseline_digest_mismatch");
        eph_fmt(res->status_note,sizeof(res->status_note),"Manifest does not match the operator-pinned digest; no file verdict issued");
        return 0;
    }
    eph_fmt(res->verification,sizeof(res->verification),"operator_pinned_digest");
    if (!size || memchr(raw,0,size) || raw[0]=='\n' || raw[size-1]!='\n' || strstr(raw,"\n\n")) { free(raw); return -EINVAL; }
    char *save=NULL, *line=strtok_r(raw,"\n",&save);
    if (!line || strcmp(line,"EPH-BASELINE\t1")) { free(raw); return -EINVAL; }
    eph_strset_t seen;
    eph_strset_init(&seen);
    size_t checked=0, failed=0;
    while ((line=strtok_r(NULL,"\n",&save))) {
        char *tab=strchr(line,'\t');
        if (!tab || (size_t)(tab-line)!=64 || strchr(tab+1,'\t') || !absolute_manifest_path(tab+1)) { rc=-EINVAL; break; }
        *tab=0;
        bool valid=true;
        for (size_t i=0;i<64;i++) if (!isxdigit((unsigned char)line[i])) valid=false;
        if (!valid || eph_strset_contains(&seen,tab+1)) { rc=-EINVAL; break; }
        if (eph_strset_add(&seen,tab+1)<0) { rc=-ENOMEM; break; }
    }
    /* Validate the entire manifest before comparing any file. */
    if (!rc && !seen.count) rc=-EINVAL;
    if (rc<0) { eph_strset_free(&seen); free(raw); return rc; }
    /* Header and records were tokenized in place. Walk original byte lengths. */
    char *record=raw+strlen(raw)+1;
    while (record<raw+size) {
        if (!*record) { record++; continue; }
        char *expected=record;
        char *path=expected+65;
        record=path+strlen(path)+1;
        int hrc=hash_beneath(ctx->filesystem_root,path,digest);
        if (hrc<0) {
            failed++;
            if (hrc==-ENOENT) eph_report_add_finding(report,"fi_file_baseline",EPH_ENGINE_FILE_INTEGRITY,"T19",EPH_SEV_HIGH,
                "Baseline file is missing",path,"An operator-pinned manifest names a file absent from the selected filesystem root. Verify approved updates and image completeness.");
            continue;
        }
        checked++;
        if (strcasecmp(expected,digest)) eph_report_add_finding(report,"fi_file_baseline",EPH_ENGINE_FILE_INTEGRITY,"T19",EPH_SEV_HIGH,
            "File differs from pinned baseline",path,"SHA-256 differs from the selected manifest. Investigate approved software changes before attributing the difference to malware.");
    }
    if (failed || !checked) res->status=EPH_STATUS_DEGRADED;
    eph_fmt(res->status_note,sizeof(res->status_note),"checked=%zu unavailable=%zu root=%s",checked,failed,ctx->filesystem_root);
    eph_strset_free(&seen);
    free(raw);
    return 0;
}
static int run_mapping_provenance(const eph_ctx_t *ctx, eph_report_t *report, eph_detector_result_t *res) {
    eph_fmt(res->source,sizeof(res->source),"%s",ctx->proc_root);
    eph_fmt(res->coverage,sizeof(res->coverage),"Process leaders visible in this proc mount; executable mapping metadata only, no memory-content verification");
    eph_strset_t pids;
    eph_strset_init(&pids);
    int rc=eph_raw_list_dir(ctx->proc_root,&pids);
    if (rc<0) { eph_strset_free(&pids); return rc; }
    size_t processes=0, mappings=0, anonymous=0, deleted=0, failures=0;
    for (size_t i=0;i<pids.count;i++) {
        if (!eph_is_numeric(pids.items[i])) continue;
        char path[512];
        eph_fmt(path,sizeof(path),"%s/%s/maps",ctx->proc_root,pids.items[i]);
        char *raw=NULL;
        rc=eph_raw_read_file(path,&raw,NULL);
        if (rc<0) { if (rc!=-ENOENT && rc!=-ESRCH) failures++; continue; }
        processes++;
        char *save=NULL;
        for (char *line=strtok_r(raw,"\n",&save);line;line=strtok_r(NULL,"\n",&save)) {
            unsigned long long start,end,offset,inode;
            unsigned int major,minor;
            char perms[5];
            int position=0;
            if (sscanf(line,"%llx-%llx %4s %llx %x:%x %llu %n",&start,&end,perms,&offset,&major,&minor,&inode,&position)!=7 ||
                start>=end || strlen(perms)!=4) { failures++; continue; }
            if (perms[2]!='x') continue;
            mappings++;
            const char *backing=line+position;
            bool anon=!*backing || !strncmp(backing,"[anon",5) || !strncmp(backing,"/memfd:",7);
            bool removed=strstr(backing," (deleted)")!=NULL;
            anonymous+=anon;
            deleted+=removed;
            if (ctx->verbose && (anon || removed)) {
                char artifact[512];
                eph_fmt(artifact,sizeof(artifact),"pid=%s address=0x%llx backing=%s",pids.items[i],start,*backing?backing:"anonymous");
                eph_report_add_finding(report,"fi_process_mappings",EPH_ENGINE_FILE_INTEGRITY,"T20",EPH_SEV_INFO,
                    "Executable mapping requires provenance context",artifact,
                    "Anonymous or deleted executable backing can be legitimate JIT, memfd loading, instrumentation, or software replacement. Mapping metadata alone does not establish injection.");
            }
        }
        free(raw);
    }
    if (failures || !processes) res->status=EPH_STATUS_DEGRADED;
    eph_fmt(res->status_note,sizeof(res->status_note),"processes=%zu executable=%zu anonymous=%zu deleted=%zu failed=%zu; namespace scope follows proc mount",processes,mappings,anonymous,deleted,failures);
    eph_strset_free(&pids);
    return 0;
}
static const eph_detector_t detectors[]={
    {.id="fi_file_baseline",.name="Pinned file baseline integrity",.description="Compare regular files against an operator-pinned SHA-256 manifest",.engine=EPH_ENGINE_FILE_INTEGRITY,.techniques="T19",.needs_root=false,.run=run_baseline},
    {.id="fi_process_mappings",.name="Executable mapping provenance",.description="Inventory executable mapping backing with explicit namespace scope",.engine=EPH_ENGINE_FILE_INTEGRITY,.techniques="T20",.needs_root=false,.run=run_mapping_provenance},
};
const eph_detector_t *eph_file_integrity_detectors(size_t *count) { if(count)*count=sizeof(detectors)/sizeof(detectors[0]); return detectors; }
