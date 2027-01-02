#include <rc.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <utils.h>
#include <bcmnvram.h>
#include <shutils.h>
#include <syslog.h>
#include <errno.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <dirent.h>
#include <arpa/inet.h>
#include <network_utility.h>
#include "rc_ipsec.h"
#ifdef RTCONFIG_OPENVPN
#include <openvpn_config.h>
#endif

/* for struct utsname */
#include <sys/utsname.h>

#ifdef IPSEC_DEBUG
#define DBG(args) _dprintf args
#endif

#define wan_prefix(unit, prefix)	snprintf(prefix, sizeof(prefix), "wan%d_", unit)

void rc_ipsec_topology_set();

static int ipsec_private_dir(const char *path)
{
	struct stat st;
	int descriptor, result;

	if (mkdir(path, 0700) < 0 && errno != EEXIST)
		return -1;
	descriptor = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
	if (descriptor < 0)
		return -1;
	result = fstat(descriptor, &st);
	if (result == 0 && st.st_uid == 0 && st.st_gid == 0)
		result = fchmod(descriptor, 0700);
	else
		result = -1;
	close(descriptor);
	return result;
}

static int ipsec_secure_ca_files(void)
{
	DIR *directory;
	struct dirent *entry;
	struct stat st;
	char path[512];
	int descriptor, result = 0;
	size_t length;

	directory = opendir("/jffs/ca_files");
	if (!directory)
		return -1;
	while ((entry = readdir(directory)) != NULL) {
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
			continue;
		if (snprintf(path, sizeof(path), "%s%s", FILE_PATH_CA_ETC,
					 entry->d_name) >= sizeof(path)) {
			result = -1;
			break;
		}
		if (lstat(path, &st) < 0) {
			result = -1;
			break;
		}
		length = strlen(entry->d_name);
		if (!S_ISREG(st.st_mode) || st.st_uid != 0 || st.st_gid != 0 ||
			st.st_nlink != 1 || (length >= 3 &&
			!strcmp(entry->d_name + length - 3, ".sh") && (st.st_mode & 0077))) {
			if (unlink(path) < 0) {
				result = -1;
				break;
			}
			continue;
		}
		descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
		if (descriptor < 0) {
			result = -1;
			break;
		}
		result = fchmod(descriptor, length >= 3 &&
				!strcmp(entry->d_name + length - 3, ".sh") ? 0700 : 0600);
		close(descriptor);
		if (result < 0)
			break;
	}
	closedir(directory);
	return result;
}

static int ipsec_secure_dirs(void)
{
	struct stat st;

	if (lstat("/tmp", &st) < 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 ||
		((st.st_mode & 0022) && !(st.st_mode & S_ISVTX)))
		return -1;
	if (lstat("/jffs", &st) < 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 ||
		(st.st_mode & 0022))
		return -1;
	if (ipsec_private_dir(FILE_PATH_IPSEC_PRIVATE_DIR) < 0 ||
		ipsec_private_dir("/jffs/ca_files") < 0)
		return -1;
	return ipsec_secure_ca_files();
}

static FILE *ipsec_script_open(const char *path, int append)
{
	struct stat st;
	FILE *stream;
	int descriptor;

	if (ipsec_secure_dirs() < 0)
		return NULL;
	if (!append && unlink(path) < 0 && errno != ENOENT)
		return NULL;
	descriptor = open(path, O_WRONLY | O_NOFOLLOW | O_NONBLOCK |
					  (append ? O_APPEND : O_CREAT | O_EXCL), 0700);
	if (descriptor < 0)
		return NULL;
	if (fstat(descriptor, &st) < 0 || !S_ISREG(st.st_mode) ||
		st.st_uid != 0 || st.st_gid != 0 || st.st_nlink != 1 ||
		(st.st_mode & 0077) || fchmod(descriptor, 0700) < 0) {
		close(descriptor);
		return NULL;
	}
	stream = fdopen(descriptor, append ? "a" : "w");
	if (!stream)
		close(descriptor);
	return stream;
}

static FILE *ipsec_config_open(const char *path, int append)
{
	struct stat st;
	FILE *stream;
	int descriptor;

	descriptor = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK |
				  (append ? O_APPEND : 0), 0600);
	if (descriptor < 0)
		return NULL;
	if (fstat(descriptor, &st) < 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
		fchmod(descriptor, 0600) < 0 || fchown(descriptor, 0, 0) < 0 ||
		fchmod(descriptor, 0600) < 0 || (!append && ftruncate(descriptor, 0) < 0)) {
		close(descriptor);
		return NULL;
	}
	stream = fdopen(descriptor, append ? "a" : "w");
	if (!stream)
		close(descriptor);
	return stream;
}

static FILE *ipsec_state_open(const char *path, int create)
{
	struct stat st;
	FILE *stream;
	int flags = O_NOFOLLOW | O_NONBLOCK;
	int descriptor;

	flags |= create ? O_WRONLY | O_CREAT | O_EXCL : O_RDONLY;
	descriptor = open(path, flags, 0600);
	if (descriptor < 0)
		return NULL;
	if (fstat(descriptor, &st) < 0 || !S_ISREG(st.st_mode) ||
		st.st_uid != 0 || st.st_gid != 0 || st.st_nlink != 1 ||
		(st.st_mode & 0077) || (create && fchmod(descriptor, 0600) < 0)) {
		close(descriptor);
		return NULL;
	}
	stream = fdopen(descriptor, create ? "w" : "r");
	if (!stream)
		close(descriptor);
	return stream;
}

static int ipsec_run_script(const char *path)
{
	struct stat st;
	mode_t saved_umask;
	int descriptor, result;
	char *arguments[] = { "/bin/sh", (char *)path, NULL };

	if (ipsec_secure_dirs() < 0)
		return -1;
	descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
	if (descriptor < 0)
		return -1;
	result = fstat(descriptor, &st);
	close(descriptor);
	if (result < 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
		st.st_gid != 0 || st.st_nlink != 1 || (st.st_mode & 0077)) {
		logmessage("ipsec", "Refusing unsafe helper script");
		return -1;
	}
	saved_umask = umask(077);
	result = _eval(arguments, NULL, 0, NULL);
	umask(saved_umask);
	return result;
}

FILE *rc_ipsec_cert_open(const char *path)
{
	const char *name;
	FILE *stream;

	if (strncmp(path, FILE_PATH_CA_ETC, strlen(FILE_PATH_CA_ETC)))
		return NULL;
	name = path + strlen(FILE_PATH_CA_ETC);
	if (!*name || !strcmp(name, ".") || !strcmp(name, "..") || strchr(name, '/'))
		return NULL;
	stream = ipsec_script_open(path, 0);
	if (stream && fchmod(fileno(stream), 0600) < 0) {
		fclose(stream);
		return NULL;
	}
	return stream;
}

/*ike version : v1, v2, auto:ike*/
char ikev[IKE_TYPE_MAX_NUM][SZ_MIN] = {
    {"ike"},
    {"ikev1"},
    {"ikev2"},
};
/*ike default: 3des-sha1-modp1536, aes128-sha1-modp2048*/
char encryp[ENCRYPTION_TYPE_MAX_NUM][SZ_MIN] = {
    {"des"},   
    {"3des"},
    {"aes128"},
    {"aes192"},
    {"aes256"},
    {"aes128gcm16"},
    {"aes256gcm16"},
    {"chacha20poly1305"},
};

static int ipsec_encr_is_aead(int i)
{
	return i >= ENCRYPTION_TYPE_AES128GCM16 && i < ENCRYPTION_TYPE_MAX_NUM;
}

/*hash default is sha1*/
char hash[HASH_TYPE_MAX_NUM][SZ_MIN] = {
    {"md5"},
    {"sha1"},
    {"sha256"},
    {"sha384"},
    {"sha512"},
};

/*DH: default group is modp1536,modp2048*/
char dh_group[DH_GROUP_MAX_NUM][SZ_MIN] = {
/*Regular MODP Groups*/
    {"modp768"},      /*DH Group 1  : 768bits*/
    {"modp1024"},     /*DH Group 2  : 1024bits*/
    {"modp1536"},     /*DH Group 5  : 1536bits*/
    {"modp2048"},     /*DH Group 14 : 2048bits*/
    {"modp3072"},     /*DH Group 15 : 3072bits*/
    {"modp4096"},     /*DH Group 16 : 4096bits*/
    {"modp6144"},     /*DH Group 17 : 6144bits*/
    {"modp8192"},     /*DH Group 18 : 8192bits*/
/*ECP Groups (NIST curves)*/
    {"ecp256"},       /*DH Group 19 : 256bit Random ECP (NIST P-256)*/
    {"ecp384"},       /*DH Group 20 : 384bit Random ECP (NIST P-384)*/
    {"ecp521"},       /*DH Group 21 : 521bit Random ECP (NIST P-521)*/
/*Modulo Prime Groups with Prime Order Subgroup*/
    {"modp1024s160"}, /*DH Group 22 : 1024bits MODP with 160bit Prime Order Subgroup*/
    {"modp2048s224"}, /*DH Group 23 : 2048bits MODP with 224bit Prime Order Subgroup*/
    {"modp2048s256"}, /*DH Group 24 : 2048bits MODP with 256bit Prime Order Subgroup*/
/*Additional ECP Groups*/
    {"ecp192"},       /*DH Group 25 : 192bit Random ECP (NIST P-192)*/
    {"ecp224"},       /*DH Group 26 : 224bit Random ECP (NIST P-224)*/
/*ECP Brainpool Groups*/
    {"ecp224bp"},     /*DH Group 27 : 224bit Brainpool ECP*/
    {"ecp256bp"},     /*DH Group 28 : 256bit Brainpool ECP*/
    {"ecp384bp"},     /*DH Group 29 : 384bit Brainpool ECP*/
    {"ecp512bp"},     /*DH Group 30 : 512bit Brainpool ECP*/
/*Modern Elliptic Curves*/
    {"curve25519"},   /*DH Group 31 : Curve25519*/
    {"curve448"},     /*DH Group 32 : Curve448*/
};

static ipsec_samba_t samba_prof;
static ipsec_samba_t pre_samba_prof;

static ipsec_prof_t prof[2][MAX_PROF_NUM];

static int _ipsec_director_active_unit(void)
{
	int i, active = 0, unit = 0;

	for (i = 0; i < MAX_PROF_NUM; i++) {
		if (prof[PROF_CLI][i].ipsec_conn_en == IPSEC_CONN_EN_UP &&
		    prof[PROF_CLI][i].vpn_type == VPN_TYPE_NET_NET_CLI) {
			active++;
			unit = i + 1;
		}
	}
	return active == 1 ? unit : 0;
}

static int _ipsec_director_selective_unit(void)
{
	char key[40];
	int unit = _ipsec_director_active_unit();

	if (!unit)
		return 0;
	snprintf(key, sizeof(key), "ipsec_client%d_routing_mode", unit);
	return nvram_match(key, "director") ? unit : 0;
}

/* Phase 2 encryption bits: AES-GCM / ChaCha20-Poly1305 (32/64/128) have no
 * ESP transform in the router kernel, which only offers the CBC ciphers
 * (bits 1-16) with HMAC. */
#define IPSEC_ESP_AEAD_BITS	0xE0
#define IPSEC_ESP_CBC_BITS	0x1F

/* An enabled profile that offers only AEAD ciphers in Phase 2. Profiles that
 * also offer a CBC cipher keep the kernel path: the AEAD ciphers are left out
 * of their ESP proposal (ipsec_conf_phase2_set). */
static int _ipsec_esp_aead_only(void)
{
	int type, i;

	for (type = PROF_CLI; type < PROF_ALL; type++) {
		for (i = 0; i < MAX_PROF_NUM; i++) {
			if (prof[type][i].ipsec_conn_en == IPSEC_CONN_EN_UP &&
			    (prof[type][i].encryption_p2_ext & IPSEC_ESP_AEAD_BITS) &&
			    !(prof[type][i].encryption_p2_ext & IPSEC_ESP_CBC_BITS))
				return 1;
		}
	}
	return 0;
}

/*
 * The ESP data path is chosen automatically: kernel XFRM, several times
 * faster, unless something needs userspace libipsec through ipsec0:
 *  - VPN Director per-client routing: kernel policies are not
 *    interface-bound, so the per-client selection cannot be honoured;
 *  - a profile offering only AES-GCM / ChaCha20-Poly1305 in Phase 2.
 * nvram ipsec_datapath=libipsec forces userspace for troubleshooting.
 * Returns why libipsec is needed, or NULL for the kernel data path.
 */
static const char *_ipsec_libipsec_reason(void)
{
	if (nvram_match("ipsec_datapath", "libipsec"))
		return "ipsec_datapath=libipsec";
	if (_ipsec_director_selective_unit())
		return "VPN Director per-client rules";
	if (_ipsec_esp_aead_only())
		return "only AES-GCM/ChaCha20-Poly1305 in Phase 2";
	return NULL;
}

static int ipsec_kernel_mode(void)
{
	return _ipsec_libipsec_reason() == NULL;
}

static void _ipsec_director_config_snapshot(char *current, size_t size)
{
	char key[40];
	int unit = _ipsec_director_active_unit();

	if (unit) {
		snprintf(key, sizeof(key), "ipsec_client%d_routing_mode", unit);
		snprintf(current, size, "%d:%s", unit,
			 nvram_match(key, "director") ? "director" : "full");
	}
}

static int _ipsec_director_config_changed(const char *current)
{
	char path[128], saved[8192] = {0};
	FILE *fp;
	size_t length;
	int changed = 0;

	snprintf(path, sizeof(path), FILE_PATH_IPSEC_PRIVATE_DIR "/director-config");
	fp = ipsec_state_open(path, 0);
	if (!fp)
		return 1;
	if (!fgets(saved, sizeof(saved), fp)) {
		changed = 1;
	}
	else {
		length = strlen(saved);
		if (!length || saved[length - 1] != '\n')
			changed = 1;
		else {
			saved[length - 1] = '\0';
			length = strlen(current);
			changed = strncmp(current, saved, length) != 0 ||
				(saved[length] && saved[length] != ':');
		}
	}
	fclose(fp);
	return changed;
}

static int _ipsec_director_config_save(const char *current)
{
	char path[128], temporary[136];
	FILE *fp;
	int written, closed;

	snprintf(path, sizeof(path), FILE_PATH_IPSEC_PRIVATE_DIR "/director-config");
	snprintf(temporary, sizeof(temporary), "%s.new", path);
	if (unlink(temporary) < 0 && errno != ENOENT)
		return -1;
	fp = ipsec_state_open(temporary, 1);
	if (!fp)
		return -1;
	written = fprintf(fp, "%s\n", current) >= 0;
	closed = fclose(fp) == 0;
	if (!written || !closed || rename(temporary, path) < 0) {
		unlink(temporary);
		return -1;
	}
	return 0;
}
static pki_ca_t ca_tab[CA_FILES_MAX_NUM];

int get_active_wan_unit(void)
{
    int active_wan_unit = 0;
#ifdef RTCONFIG_DUALWAN
    int connected = 0;
    if(nvram_match("wans_mode", "lb")){
        for(active_wan_unit = WAN_UNIT_FIRST; active_wan_unit < WAN_UNIT_MAX; active_wan_unit++){
            if(is_wan_connect(active_wan_unit)){
                connected = 1;
                break;
            }
        }

        if(!connected)
            active_wan_unit = WAN_UNIT_FIRST;
    }
    else
#endif
		active_wan_unit = wan_primary_ifunit();

	return active_wan_unit;
}

/*param 1: char *p_end , IN : the src of string buf */
int ipsec_profile_str_parse(char *p_end, char *p_tmp, size_t capacity, int *nsize_shifft)
{
	char *end = strchr(p_end, '>');
	size_t length = end ? (size_t)(end - p_end) : strlen(p_end);

	*nsize_shifft = 0;
	if(length >= capacity){
		if(capacity)
			*p_tmp = '\0';
		return 0;
	}
	memcpy(p_tmp, p_end, length);
	p_tmp[length] = '\0';
	*nsize_shifft = length + (end != NULL);
	if(end)
		*end = '\0';
	return 1;
}

static int ipsec_ipv4_prefix_valid(const char *value);
static int ipsec_ipv4_prefix_list_valid(const char *value);

static int
ipsec_profile_field_count_valid(const char *profile_data)
{
	int field_count = 1;

	for(; *profile_data; profile_data++){
		if(*profile_data == '>')
			field_count++;
	}
	return field_count == 38 || field_count == 43;
}

static int ipsec_ike_type_idx_get(char *data);
static int ipsec_esp_type_idx_get(char *data);
static int
ipsec_profile_valid(const char *data, int extended)
{
	static const size_t capacities[] = {
		11, SZ_MIN, SZ_MIN, SZ_128BUF, SZ_MIN, SZ_128BUF, 11,
		SZ_MIN + 1, SZ_128BUF + 1, 11, SZ_128BUF + 1, 11,
		SZ_MIN, SZ_MIN, SZ_MIN, 11, 11, 11, 11, 11,
		SZ_128BUF, SZ_128BUF, 11, 11, SZ_MIN + 1, SZ_MIN + 1,
		SZ_MIN, 11, 11, 11, 11, 11, 11, 11, 11, 11,
		SZ_64BUF, 11, SZ_MIN, SZ_128BUF, SZ_128BUF, SZ_128BUF, SZ_128BUF
	};
	const char *field = data, *end, *part, *separator;
	size_t length, capacity;
	int index = 0, parts;

	if(!data || strnlen(data, SZ_BUF) >= SZ_BUF)
		return 0;
	if(!extended && !ipsec_profile_field_count_valid(data))
		return 0;
	do {
		end = strchr(field, '>');
		length = end ? (size_t)(end - field) : strlen(field);
		if(index >= (extended ? 6 : 43))
			return 0;
		capacity = extended ? 11 : capacities[index];
		if(length >= capacity)
			return 0;
		if(!extended){
				if((index == 8 || index == 10) &&
					!(length == 4 && !memcmp(field, "null", 4)) &&
					(!length || *field != '<'))
				return 0;
			if(index == 14 && length && !memchr(field, '/', length) &&
			   length + sizeof(".0/24") > capacity)
				return 0;
			if(index == 36 && !(length == 4 && !memcmp(field, "null", 4))){
				if(!length || *field != '<')
					return 0;
				part = field + 1;
				parts = 0;
				while(part <= field + length){
					separator = memchr(part, '<', (size_t)(field + length - part));
					if((size_t)((separator ? separator : field + length) - part) >= SZ_MIN)
						return 0;
					parts++;
					if(!separator)
						break;
					part = separator + 1;
				}
				if(parts != 4)
					return 0;
			}
		}
		index++;
		if(end)
			field = end + 1;
	} while(end);
	return extended ? index == 6 : (index == 38 || index == 43);
}

/*param 1: char *p_end , IN : the src of string buf */
/*param 2: int *nsize_shifft , OUT: nsize_shifft: OUTPUT*/
int ipsec_profile_int_parse(int ike_esp_type, char *p_end, int *nsize_shifft)
{
    int i = 1, i_value = -1;
    char *p_head = p_end;
    if('n' == *p_head){ i_value = 0; }
	while(*p_end && *p_end != '>'){ p_end++; }
	i = p_end - p_head;
	*nsize_shifft = i + (*p_end == '>');
	*p_end = '\0';
    if(0 != i_value){
        if(FLAG_IKE_ENCRYPT == ike_esp_type){
			i_value = ipsec_ike_type_idx_get(p_head);
        } else if(FLAG_ESP_HASH == ike_esp_type){
			i_value = ipsec_esp_type_idx_get(p_head);
        } else if(FLAG_KEY_CHAG_VER == ike_esp_type){
            if(('a' == *p_head) && ('u' == *(p_head + 1))){
               i_value = IKE_TYPE_AUTO; 
            } else {
			   i_value = atoi(p_head);
            }
        } else if(FLAG_NONE == ike_esp_type){
			i_value = atoi(p_head);
        }
    }
    return i_value;
}

/* function compares the two strings s1 and s2.*/
/* if s1 is fouund to be less than, to match, or be greater than s2.*/
/* the last character of all type of ike and esp is different. */
/* that's why just compare last character */
int reverse_str_cmp(char *s1, char *s2)
{
    int n = 0;
    int sz_s1 = strlen(s1), sz_s2 = strlen(s2);
    if(sz_s1 != sz_s2) {
        return 0;
    }
    n = sz_s1;
    while(0 != n){
        if(s1[n] != s2[n]){
            return 0;
        }else{
            return n;
        }
        n--;
    }
    return sz_s2;
}

int ipsec_ike_type_idx_get(char *data)
{
    int i = 0;
    encryption_type_t ike_type_idx = ENCRYPTION_TYPE_MAX_NUM; /*default : auto*/
    if(0 == strcmp(data, "auto")){
        return ENCRYPTION_TYPE_MAX_NUM;
    }
    if(strlen(data) == strlen("des")){
        return ENCRYPTION_TYPE_DES;
    }
    for(i = ENCRYPTION_TYPE_3DES; i < ENCRYPTION_TYPE_MAX_NUM; i++){
        if(0 == reverse_str_cmp(data, encryp[i])){
            continue;
        }else{
            return i;
        }
    }
    return ike_type_idx;
}

int ipsec_esp_type_idx_get(char *data)
{
    int i = 0;
    encryption_type_t ike_type_idx = HASH_TYPE_MAX_NUM; /*default : auto*/
    if(0 == strcmp(data, "auto")){
        return HASH_TYPE_MAX_NUM;
    }
    if(strlen(data) == strlen("md5")){
        return HASH_TYPE_MD5;
    }
    for(i = HASH_TYPE_SHA1; i < HASH_TYPE_MAX_NUM; i++){
        if(0 == reverse_str_cmp(data, hash[i])){
            continue;
        }else{
            return i;
        }
    }
    return ike_type_idx;
}

void ipsec_samba_prof_fill(char *p_data)
{
    int i = 1;
    char *p_end = NULL, *p_tmp = NULL;
    p_end = p_data;

	p_end += i;/*to shifft next '>'*/
    /*DNS1*/
    p_tmp = &(samba_prof.dns1[0]);
	if(!ipsec_profile_str_parse(p_end, p_tmp, sizeof(samba_prof.dns1), &i)) return;
//DBG(("dns1:%s\n", samba_prof.dns1));
    p_end += i;/*to shifft next '>'*/
    /*DNS2*/
    p_tmp = &(samba_prof.dns2[0]);
	if(!ipsec_profile_str_parse(p_end, p_tmp, sizeof(samba_prof.dns2), &i)) return;
//DBG(("dns2:%s\n", samba_prof.dns2));
    p_end += i ;/*to shifft next '>'*/
    /*NBIOS1*/
    p_tmp = &(samba_prof.nbios1[0]);
	if(!ipsec_profile_str_parse(p_end, p_tmp, sizeof(samba_prof.nbios1), &i)) return;
//DBG(("nbios1:%s\n", samba_prof.nbios1));
    p_end += i;/*to shifft next '>'*/
    /*NBIOS2*/
    p_tmp = &(samba_prof.nbios2[0]);
	if(!ipsec_profile_str_parse(p_end, p_tmp, sizeof(samba_prof.nbios2), &i)) return;
//DBG(("nbios2:%s\n", samba_prof.nbios2));
    //p_end += i;
    return;
}

void ipsec_prof_fill(int prof_idx, char *p_data, ipsec_prof_type_t prof_type)
{
    int i = 1;
    char *p_end = NULL, *p_tmp = NULL, *ptr=NULL;;
	if(!ipsec_profile_valid(p_data, 0)){
		memset(&prof[prof_type][prof_idx], 0, sizeof(prof[prof_type][prof_idx]));
		return;
	}
    p_end = p_data;

    /*vpn_type*/
    prof[prof_type][prof_idx].vpn_type = (uint8_t)ipsec_profile_int_parse(FLAG_NONE,
                                                               p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*profilename*/    
    p_tmp = &(prof[prof_type][prof_idx].profilename[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].profilename), &i);
    p_end += i ;
    /*remote_gateway_method*/
    p_tmp = &(prof[prof_type][prof_idx].remote_gateway_method[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].remote_gateway_method), &i);
    p_end += i ;
    /*remote gateway*/
    p_tmp = &(prof[prof_type][prof_idx].remote_gateway[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].remote_gateway), &i);
    p_end += i ;
    /*local public interface*/
    p_tmp = &(prof[prof_type][prof_idx].local_public_interface[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].local_public_interface), &i);
    p_end += i ;
    /*local public ip*/
    p_tmp = &(prof[prof_type][prof_idx].local_pub_ip[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].local_pub_ip), &i);
    p_end += i ;
    /*auth_method*/
    prof[prof_type][prof_idx].auth_method = (uint8_t)ipsec_profile_int_parse(FLAG_NONE,
                                                                  p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*auth method value -- psk password or private key of rsa*/
    p_tmp = &(prof[prof_type][prof_idx].auth_method_key[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].auth_method_key), &i);
    p_end += i;
	/*p_end+1 for skipping '<'*/
	if(*p_end == '<') p_end += 1;
    /*to parse local subnet e.g.192.168.2.1/24> [local_port] 0>*/
    p_tmp = &(prof[prof_type][prof_idx].local_subnet[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].local_subnet), &i);
	 /*to replace '<' to ',' e.g. 192.168.3.1/16,192.168.2.1/24*/
	while ((ptr=strchr(p_tmp, '<'))!=NULL) *ptr = ',';
	
    p_end += i;
    /*local port*/
    prof[prof_type][prof_idx].local_port = (uint16_t)ipsec_profile_int_parse(FLAG_NONE,
                                                                  p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*remote subnet*/
    /*to parse remote subnet e.g. <192.168.3.1/16>3600>*/
    /*p_end+1 for skipping '<'*/
	if(*p_end == '<') p_end += 1;
    p_tmp = &(prof[prof_type][prof_idx].remote_subnet[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].remote_subnet), &i);
    /*to replace '<' to ',' e.g. 192.168.3.1/16,192.168.2.1/24*/
	while ((ptr=strchr(p_tmp, '<'))!=NULL) *ptr = ',';
    
    p_end += i ;
    /*remote port*/
    prof[prof_type][prof_idx].remote_port = (uint16_t)ipsec_profile_int_parse(FLAG_NONE,
                                                                     p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*tunnel type: transport or tunnel*/
    p_tmp = &(prof[prof_type][prof_idx].tun_type[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].tun_type), &i);
	/* Client profiles carry LAN subnets through the tunnel: transport mode
	 * cannot do that and libipsec does not implement it. Older profiles may
	 * still say "transport". */
	if (prof_type == PROF_CLI)
		strlcpy(p_tmp, "tunnel", sizeof(prof[prof_type][prof_idx].tun_type));
    p_end += i;
    /*virtual ip en */
    p_tmp = &(prof[prof_type][prof_idx].virtual_ip_en[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].virtual_ip_en), &i);
    p_end += i;
	
    /*virtual ip subnet*/
    p_tmp = &(prof[prof_type][prof_idx].virtual_subnet[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].virtual_subnet), &i);
	/* if virtual_subnet=x.x.x, convert to x.x.x.0/24 */
	if(0 != strcmp(p_tmp, "") && 0 == strstr(p_tmp, "/"))	
		strlcat(prof[prof_type][prof_idx].virtual_subnet, ".0/24", sizeof(prof[prof_type][prof_idx].virtual_subnet));
	
    p_end += i;
    /*accessible_networks*/
    prof[prof_type][prof_idx].accessible_networks = (uint8_t)ipsec_profile_int_parse(
                                                          FLAG_NONE, p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*ike*/
    prof[prof_type][prof_idx].ike = (uint8_t)ipsec_profile_int_parse(FLAG_KEY_CHAG_VER,
                                                          p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*encryption_p1*/
    prof[prof_type][prof_idx].encryption_p1 = (uint8_t)ipsec_profile_int_parse(
                                                 FLAG_IKE_ENCRYPT, p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*hash_p1*/
    prof[prof_type][prof_idx].hash_p1 = (uint8_t)ipsec_profile_int_parse(
                                           FLAG_ESP_HASH, p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*exchange*/
    prof[prof_type][prof_idx].exchange = (uint8_t)ipsec_profile_int_parse(FLAG_NONE,
                                                               p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*local id*/
    p_tmp = &(prof[prof_type][prof_idx].local_id[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].local_id), &i);
    p_end += i;
    /*remote_id*/
    p_tmp = &(prof[prof_type][prof_idx].remote_id[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].remote_id), &i);
    p_end += i;
    /*keylife_p1*/
    prof[prof_type][prof_idx].keylife_p1 = (uint32_t)ipsec_profile_int_parse(FLAG_NONE,
                                                                  p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*xauth*/
    prof[prof_type][prof_idx].xauth = (uint8_t)ipsec_profile_int_parse(FLAG_NONE,
                                                                 p_end, &i);
    p_end += i;
    /*xauth_account*/
    p_tmp = &(prof[prof_type][prof_idx].xauth_account[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].xauth_account), &i);
    p_end += i;
    /*xauth_password*/
    p_tmp = &(prof[prof_type][prof_idx].xauth_password[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].xauth_password), &i);
    p_end += i;
    /*xauth_server_type,USER auth: auth2meth for IKEv2*/
    p_tmp = &(prof[prof_type][prof_idx].rightauth2_method[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].rightauth2_method), &i);
    p_end += i;
    /* leftauth_method = rightauth2_method if leftauth_method is not given */
    snprintf(prof[prof_type][prof_idx].leftauth_method, sizeof(prof[prof_type][prof_idx].leftauth_method), "%s", prof[prof_type][prof_idx].rightauth2_method);

    /*traversal*/
    prof[prof_type][prof_idx].traversal = (uint16_t)ipsec_profile_int_parse(FLAG_NONE,
                                                                 p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*ike_isakmp*/
    prof[prof_type][prof_idx].ike_isakmp_port = (uint16_t)ipsec_profile_int_parse(
                                                    FLAG_NONE, p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*ike_isakmp_nat*/
    prof[prof_type][prof_idx].ike_isakmp_nat_port = (uint16_t)ipsec_profile_int_parse(
                                                        FLAG_NONE, p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*ipsec_dpd*/
    prof[prof_type][prof_idx].ipsec_dpd = (uint16_t)ipsec_profile_int_parse(
                                              FLAG_NONE, p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*dead_peer_detection*/
    prof[prof_type][prof_idx].dead_peer_detection = (uint16_t)ipsec_profile_int_parse(
                                                        FLAG_NONE, p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*encryption_p2*/
    prof[prof_type][prof_idx].encryption_p2 = (uint16_t)ipsec_profile_int_parse(
                                                  FLAG_IKE_ENCRYPT, p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*hash_p2*/
    prof[prof_type][prof_idx].hash_p2 = (uint16_t)ipsec_profile_int_parse(FLAG_ESP_HASH,
                                                               p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*keylife_p2: IPSEC phase 2*/
    prof[prof_type][prof_idx].keylife_p2 = (uint32_t)ipsec_profile_int_parse(FLAG_NONE,
                                                                  p_end, &i);
    p_end += i; /*to shifft next '>'*/
    /*keyingtries*/
    prof[prof_type][prof_idx].keyingtries = (uint16_t)ipsec_profile_int_parse(FLAG_NONE,
                                                                   p_end, &i);
    p_end += i; /*to shifft next '>'*/
	/*
	 * Client profiles that initiate their tunnel must keep it up: with the
	 * GUI defaults (3 tries, DPD "Clear", shown by strongSwan as
	 * dpdaction=none) a WAN outage or a failed rekey left the tunnel, and
	 * with the killswitch the LAN, down for good. keyingtries 0 is
	 * %forever; "Clear" suits a responder, an initiator restarts.
	 */
	if (prof_type == PROF_CLI &&
	    (prof[prof_type][prof_idx].vpn_type == VPN_TYPE_NET_NET_CLI ||
	     prof[prof_type][prof_idx].vpn_type == VPN_TYPE_HOST_NET_CLI)) {
		prof[prof_type][prof_idx].keyingtries = 0;
		if (prof[prof_type][prof_idx].dead_peer_detection == DPD_CLEAR)
			prof[prof_type][prof_idx].dead_peer_detection = DPD_RESTART;
	}
	/*samba settings*/
	p_tmp = &(prof[prof_type][prof_idx].samba_settings[0]);
	ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].samba_settings), &i);
	while ((ptr=strchr(p_tmp, '<'))!=NULL) *ptr = '>';  /*to replace '<' to '>' e.g. >1.1.1.1>2.2.2.2>3.3.3.3>4.4.4.4*/

    p_end += i; /*to shifft next '>'*/
    /*ipsec_conn_en*/

    if(!strstr(p_end, ">"))
    {
        prof[prof_type][prof_idx].ipsec_conn_en = atoi(p_end);
    }
    else
    {
        /* there are more parameters to be parsed */
        prof[prof_type][prof_idx].ipsec_conn_en = (uint8_t)ipsec_profile_int_parse(FLAG_NONE,
                                                                   p_end, &i);
        p_end += i;

        p_tmp = &(prof[prof_type][prof_idx].leftauth_method[0]);
		ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].leftauth_method), &i);
        p_end += i;

        p_tmp = &(prof[prof_type][prof_idx].leftcert[0]);
		ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].leftcert), &i);
        p_end += i;
        
        p_tmp = &(prof[prof_type][prof_idx].leftsendcert[0]);
		ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].leftsendcert), &i);
        p_end += i;
        
        p_tmp = &(prof[prof_type][prof_idx].leftkey[0]);
		ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].leftkey), &i);
        p_end += i;
        
        p_tmp = &(prof[prof_type][prof_idx].eap_identity[0]);
		ipsec_profile_str_parse(p_end, p_tmp, sizeof(prof[prof_type][prof_idx].eap_identity), &i);
		/*the last one doesn't need to parse ">".*/
    }

	if(prof[prof_type][prof_idx].ipsec_conn_en == IPSEC_CONN_EN_UP){
		if(prof[prof_type][prof_idx].vpn_type == VPN_TYPE_HOST_NET &&
		   !ipsec_ipv4_prefix_valid(prof[prof_type][prof_idx].virtual_subnet)){
			prof[prof_type][prof_idx].ipsec_conn_en = IPSEC_CONN_EN_DOWN;
			prof[prof_type][prof_idx].profilename[0] = '\0';
		}
		else if((prof[prof_type][prof_idx].vpn_type == VPN_TYPE_NET_NET_PEER ||
		         prof[prof_type][prof_idx].vpn_type == VPN_TYPE_NET_NET_CLI) &&
		        !ipsec_ipv4_prefix_list_valid(prof[prof_type][prof_idx].local_subnet)){
			prof[prof_type][prof_idx].ipsec_conn_en = IPSEC_CONN_EN_DOWN;
			prof[prof_type][prof_idx].profilename[0] = '\0';
		}
	}

    /*the end of profile*/
    return;
}

void ipsec_prof_fill_ext(int prof_idx, char *p_data, ipsec_prof_type_t prof_type)
{
	int i = 1;
    char *p_end = NULL;
	if(!ipsec_profile_valid(p_data, 1)){
		memset(&prof[prof_type][prof_idx], 0, sizeof(prof[prof_type][prof_idx]));
		return;
	}
    p_end = p_data;

    /*encryption_p1_ext*/
    prof[prof_type][prof_idx].encryption_p1_ext = (uint16_t)ipsec_profile_int_parse(FLAG_NONE,
                                                               p_end, &i);
    p_end += i; /*to shifft next '>'*/

	/*hash_p1_ext*/
    prof[prof_type][prof_idx].hash_p1_ext = (uint16_t)ipsec_profile_int_parse(FLAG_NONE,
                                                               p_end, &i);
	p_end += i; /*to shifft next '>'*/

	/*dh_group*/
    prof[prof_type][prof_idx].dh_group = (uint32_t)ipsec_profile_int_parse(FLAG_NONE,
                                                               p_end, &i);
	p_end += i; /*to shifft next '>'*/

	 /*encryption_p2_ext*/
    prof[prof_type][prof_idx].encryption_p2_ext = (uint16_t)ipsec_profile_int_parse(FLAG_NONE,
                                                               p_end, &i);
    p_end += i; /*to shifft next '>'*/

	/*hash_p2_ext*/
    prof[prof_type][prof_idx].hash_p2_ext = (uint16_t)ipsec_profile_int_parse(FLAG_NONE,
                                                               p_end, &i);
	p_end += i; /*to shifft next '>'*/

	/*pfs_group*/
    prof[prof_type][prof_idx].pfs_group = (uint32_t)atoi(p_end); /*the last one doesn't need to parse ">".*/

	/*the end of profile*/
	return;
}

int pre_ipsec_prof_set()
{
    char buf[SZ_MIN], buf_ext[SZ_MIN];
    char *p_tmp = NULL, buf1[SZ_BUF];
	char *p_tmp_ext = NULL, buf1_ext[SZ_BUF];
    int i, rc = 0, prof_count = 0;

    p_tmp = &buf1[0];
	p_tmp_ext = &buf1_ext[0];
    memset(p_tmp, 0, sizeof(char) * SZ_MIN);    
	memset(p_tmp_ext, 0, sizeof(char) * SZ_MIN); 
	for(prof_count = PROF_CLI; prof_count < PROF_ALL; prof_count++){
	    for(i = 1; i <= MAX_PROF_NUM; i++){
			if(PROF_SVR == prof_count){
	        	sprintf(&buf[0], "ipsec_profile_%d", i);
				sprintf(&buf_ext[0], "ipsec_profile_%d_ext", i);
			}
			else if(PROF_CLI == prof_count){
				sprintf(&buf[0], "ipsec_profile_client_%d", i);
				sprintf(&buf_ext[0], "ipsec_profile_client_%d_ext", i);
			}

			memset(&prof[prof_count][i-1], 0, sizeof(prof[prof_count][i-1]));
			if(strlen(nvram_safe_get(&buf[0])) > 0 && strlen(nvram_safe_get(&buf_ext[0])) > 0){
				if(!ipsec_profile_valid(nvram_safe_get(buf), 0) ||
				   !ipsec_profile_valid(nvram_safe_get(buf_ext), 1)){
					logmessage("ipsec", "Ignoring malformed profile %s", buf);
					continue;
				}
				strlcpy(p_tmp, nvram_safe_get(&buf[0]), sizeof(buf1));
				strlcpy(p_tmp_ext, nvram_safe_get(&buf_ext[0]), sizeof(buf1_ext));
				/*to avoid nvram that it has not been inited ready*/
				if(0 != *p_tmp){
					ipsec_prof_fill(i-1, p_tmp,prof_count);
					if(0 != *p_tmp_ext)
					ipsec_prof_fill_ext(i-1, p_tmp_ext,prof_count);
					rc = 1;
				}
			}
	    }
	}

    return rc;
}

int ipsec_firewall_profile_info(char gateways[MAX_PROF_NUM][SZ_128BUF], int *server_profile_active)
{
	int i, count = 0;

	if (!gateways || !server_profile_active)
		return 0;
	memset(gateways, 0, MAX_PROF_NUM * SZ_128BUF);
	*server_profile_active = 0;
	pre_ipsec_prof_set();

	for (i = 0; i < MAX_PROF_NUM; i++) {
		ipsec_prof_t *profile = &prof[PROF_SVR][i];
		if (profile->ipsec_conn_en == IPSEC_CONN_EN_UP &&
		    (profile->vpn_type == VPN_TYPE_NET_NET_SVR ||
		     profile->vpn_type == VPN_TYPE_NET_NET_PEER ||
		     profile->vpn_type == VPN_TYPE_HOST_NET))
			*server_profile_active = 1;

		profile = &prof[PROF_CLI][i];
		if (profile->ipsec_conn_en != IPSEC_CONN_EN_UP ||
		    (profile->vpn_type != VPN_TYPE_NET_NET_CLI &&
		     profile->vpn_type != VPN_TYPE_HOST_NET_CLI) ||
		    !profile->remote_gateway[0] ||
		    !strcmp(profile->remote_gateway, "null") ||
		    !strcmp(profile->remote_gateway, "none") ||
		    !strcmp(profile->remote_gateway, "%any"))
			continue;

		strlcpy(gateways[count++], profile->remote_gateway, SZ_128BUF);
	}
	return count;
}

int ipsec_firewall_server_pools(char pools[MAX_IPSEC_SERVER_POOLS][SZ_MIN])
{
	int i, count = 0;

	pre_ipsec_prof_set();
	for (i = 0; i < MAX_PROF_NUM; i++) {
		ipsec_prof_t *profile = &prof[PROF_SVR][i];
		if (profile->ipsec_conn_en != IPSEC_CONN_EN_DOWN &&
		    profile->vpn_type == VPN_TYPE_HOST_NET &&
		    ipsec_ipv4_prefix_valid(profile->virtual_subnet))
			strlcpy(pools[count++], profile->virtual_subnet, SZ_MIN);
	}
	if (nvram_get_int("ipsec_server_ikev1_enable"))
		strlcpy(pools[count++], "10.2.1.0/24", SZ_MIN);
	return count;
}

int pre_ipsec_samba_prof_set()
{
	char buf[SZ_BUF];
    char *p_tmp = NULL;
    int rc = 0;
	int i;
    memset((ipsec_samba_t *)&samba_prof, 0, sizeof(ipsec_samba_t));
    p_tmp = &buf[0];
    memset(p_tmp, '\0', sizeof(char) * SZ_BUF);
	
	for(i = 0; i < MAX_PROF_NUM; i++){
		if((0 != strcmp(prof[PROF_SVR][i].samba_settings, "null")) && IPSEC_CONN_EN_UP == prof[PROF_SVR][i].ipsec_conn_en
			&& VPN_TYPE_HOST_NET == prof[PROF_SVR][i].vpn_type){
				strlcpy(p_tmp, prof[PROF_SVR][i].samba_settings, sizeof(buf));
        //DBG(("pre_ipsec_samba_prof_set#%s\n", p_tmp));
        if('\0' != *p_tmp){
            ipsec_samba_prof_fill(p_tmp);
            rc = 1;
        }
				break;
		}
    }
    //DBG(("ipsec_samba#%s[p_tmp]\n", p_tmp));
	/*DBG(("dns1:%s\n, dns2:%s\n, nbns1=%s\n, nbns2=%s\n",
     samba_prof.dns1, samba_prof.dns2, samba_prof.nbios1, samba_prof.nbios2));*/
    return rc;
}


void rc_ipsec_conf_set()
{
    int rc = 0;

    rc = pre_ipsec_prof_set();
    if(0 < rc) {
        rc_ipsec_topology_set();
    }
    return;
}

/*
void rc_ipsec_secrets_init()
{
    FILE *fp = NULL;

    fp = fopen("/tmp/etc/ipsec.secrets", "w");

    fprintf(fp,"#/etc/ipsec.secrets set\n"
                " : PSK 1234567\n\n"
                "test_secret : XAUTH 1234\n"
                "tingya_secret : EAP 1234\n");
    if(NULL != fp){
        fclose(fp);
    }
    return;
}
*/

/*
 * make_before_break = no: an IKEv2 reauthentication (every ikelifetime) then
 * takes the old SAs down before the new ones come up. strongSwan 6 defaults
 * to the opposite order, and the tunnel "down" hook (ipsec_updown) that runs
 * after the new tunnel's "up" removes what both share: the LAN route in
 * table 220, the peer route and the VPN Director policy. LAN traffic then
 * fails until the tunnel is restarted.
 *
 * retry_initiate_interval: a gateway given by name that cannot be resolved
 * when the tunnel is initiated (DNS not up yet after boot or a WAN change)
 * otherwise ends the attempt for good ("initiate aborted").
 */
void rc_strongswan_conf_set()
{
	FILE *fp;
	char *user;
	const char *install_table_rule;
	const char *libipsec_reason;
	int rc, kernel_mode;

	fp = fopen("/etc/strongswan.conf", "w");
	if (fp == NULL)
		return;

	user = nvram_safe_get("http_username");
	if (*user == '\0')
		if(*(user = nvram_default_get("http_username")) == '\0')
			user = "admin";
	install_table_rule = _ipsec_director_selective_unit() ? "no" : "yes";


	fprintf(fp,
		"charon {\n"
		"	user = %s\n"
		"	threads = %d\n"
		"	send_vendor_id = yes\n"
		"	make_before_break = no\n"
		"	retry_initiate_interval = 30\n"
		"	ikesa_limit = 1024\n"
		"	init_limit_half_open = 1000\n"
		"	ikesa_table_size = 256\n"
		"	interfaces_ignore = %s\n"
		"	starter { load_warning = no }\n"
		"	load_modular = yes\n"
		"	plugins {\n"
		"		include strongswan.d/charon/*.conf\n"
		"	}\n"
		"	filelog {\n"
		"		charon {\n"
		"			path = /var/log/strongswan.charon.log\n"
		"			time_format = %%b %%e %%T\n"
		"			default = %d\n"
		"			append = no\n"
		"			flush_line = yes\n"
		"		}\n"
		"	}\n",
		user,
		nvram_get_int("ipsec_threads_num") ? : 16,
		nvram_safe_get("lan_ifname"),
		nvram_get_int("ipsec_log_level") ? : 1);
	libipsec_reason = _ipsec_libipsec_reason();
	kernel_mode = !libipsec_reason;
	if (libipsec_reason)
		logmessage("rc_ipsec", "ESP data path: userspace libipsec (%s)", libipsec_reason);
	else
		logmessage("rc_ipsec", "ESP data path: kernel");
	/* bypass-lan keeps LAN<->LAN (and router<->LAN) traffic out of kernel
	 * policies such as a 0.0.0.0/0 tunnel; libipsec does not need it. */
	fprintf(fp,
		"\tplugins {\n"
		"\t\tkernel-netlink {\n"
		"\t\t\tinstall_routing_table_rule = %s\n"
		"\t\t}\n"
		"\t\tkernel-libipsec {\n"
		"\t\t\tload = %s\n"
		"\t\t}\n"
		"\t\tbypass-lan {\n"
		"\t\t\tload = %s\n"
		"\t\t\tinterfaces_use = %s\n"
		"\t\t}\n"
		"\t}\n",
		install_table_rule,
		kernel_mode ? "no" : "yes",
		kernel_mode ? "yes" : "no",
		nvram_safe_get("lan_ifname"));

	rc = pre_ipsec_samba_prof_set();
	if (rc != 0) {
		if (('n' != samba_prof.dns1[0]) && ('\0' != samba_prof.dns1[0]))
			fprintf(fp,"	dns1=%s\n", samba_prof.dns1);
		if (('n' != samba_prof.dns2[0]) && ('\0' != samba_prof.dns2[0]))
			fprintf(fp,"	dns2=%s\n", samba_prof.dns2);
		if (('n' != samba_prof.nbios1[0]) && ('\0' != samba_prof.nbios1[0]))
			fprintf(fp,"	nbns1=%s\n", samba_prof.nbios1);
		if (('n' != samba_prof.nbios2[0]) && ('\0' != samba_prof.nbios2[0]))
			fprintf(fp,"	nbns2=%s\n", samba_prof.nbios2);
	}

	fprintf(fp, "}\n");
	fclose(fp);

	run_postconf("strongswan","/etc/strongswan.conf");
}

void rc_ipsec_ca2ipsecd_cp(FILE *fp, uint32_t idx)
{
    fprintf(fp, "cp -r %s%d_asusCert.pem /tmp/etc/ipsec.d/cacerts/\n"
                "cp -r %s%d_svrCert.pem /tmp/etc/ipsec.d/certs/\n"
                "cp -r %s%d_svrKey.pem /tmp/etc/ipsec.d/private/\n"
                "cp -r %s%d_cliCert.pem /tmp/etc/ipsec.d/certs/\n"
                "cp -r %s%d_cliKey.pem /tmp/etc/ipsec.d/private/\n"
                "echo %s > %s%d_p12.pwd\n",
                FILE_PATH_CA_ETC, idx, FILE_PATH_CA_ETC, idx,
                FILE_PATH_CA_ETC, idx, FILE_PATH_CA_ETC, idx,
                FILE_PATH_CA_ETC, idx, ca_tab[idx].p12_pwd,
                FILE_PATH_CA_ETC, idx);
    return;
}


void rc_ipsec_pki_gen_exec(uint32_t idx)
{
    FILE *fp = NULL;

	fp = ipsec_script_open(FILE_PATH_CA_GEN_SH, 1);

    if(NULL != fp){
        rc_ipsec_ca2ipsecd_cp(fp, idx);
        fclose(fp);
        DBG(("to run %s in the background!\n", FILE_PATH_CA_GEN_SH));
        //system("."FILE_PATH_CA_GEN_SH"&");
		ipsec_run_script(FILE_PATH_CA_GEN_SH);
    }
    return;
}

/* Client profiles that initiate their tunnel and should keep it up */
static int _ipsec_prof_initiator(int prof_type, int idx)
{
	return prof_type == PROF_CLI &&
	       (prof[prof_type][idx].vpn_type == VPN_TYPE_NET_NET_CLI ||
		prof[prof_type][idx].vpn_type == VPN_TYPE_HOST_NET_CLI);
}

/* profile names go into commands and scripts: only plain ones are used
 * (GUI profiles are "<name>_c<N>") */
static int _ipsec_prof_name_safe(const char *name)
{
	return *name && strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == strlen(name);
}

/* WAN unit a client profile's local interface maps to, -1 if unknown */
static int _ipsec_prof_wan_unit(int idx)
{
	const char *iface = prof[PROF_CLI][idx].local_public_interface;
	char word[80], *next;
	int unit = 0;

	if (!strcmp(iface, "wan"))
		return WAN_UNIT_FIRST;
	if (!strcmp(iface, "wan2"))
		return WAN_UNIT_SECOND;
	if (!strcmp(iface, "lan"))
		return get_wanunit_by_type(WANS_DUALWAN_IF_LAN);
	if (!strcmp(iface, "dsl"))
		return get_wanunit_by_type(WANS_DUALWAN_IF_DSL);
	if (!strcmp(iface, "usb")) {
		foreach(word, nvram_safe_get("wan_ifnames"), next) {
			if (!strcmp(word, "usb"))
				return unit;
			unit++;
		}
	}
	return -1;
}

/*
 * The WAN a client tunnel runs over went down: stop the tunnel, so charon
 * neither retries nor keeps SAs, routes and policies for a path that is
 * gone (the killswitch keeps the LAN blocked meanwhile). The WAN-up path
 * (rc_ipsec_config_init -> _ipsec_write_client_reinitiate) brings it back.
 * While the WAN is up, keyingtries %forever, DPD restart and closeaction
 * restart keep retrying a peer that is unreachable.
 */
void rc_ipsec_wan_down(int wan_unit)
{
	const char *name;
	char *argv[] = { "ipsec", "down", NULL, NULL };
	int i, unit;
	pid_t pid;

	if (!pids("charon") || !pre_ipsec_prof_set())
		return;
	for (i = 0; i < MAX_PROF_NUM; i++) {
		if (prof[PROF_CLI][i].ipsec_conn_en != IPSEC_CONN_EN_UP ||
		    !_ipsec_prof_initiator(PROF_CLI, i))
			continue;
		unit = _ipsec_prof_wan_unit(i);
		if (unit >= 0 && unit != wan_unit)
			continue;
		name = prof[PROF_CLI][i].profilename;
		if (!_ipsec_prof_name_safe(name))
			continue;
		logmessage("ipsec", "WAN %d down: stopping %s until the WAN is back", wan_unit, name);
		argv[2] = (char *)name;
		_eval(argv, NULL, 0, &pid);
	}
}

/*
 * After the WAN came (back) up, bring up every enabled client tunnel that
 * has no IKE SA: a reload does not restart a connection charon has given
 * up on, and auto=start only acts when a connection is first loaded.
 */
static void _ipsec_write_client_reinitiate(FILE *fp)
{
	const char *name;
	int i;

	for (i = 0; i < MAX_PROF_NUM; i++) {
		if (prof[PROF_CLI][i].ipsec_conn_en != IPSEC_CONN_EN_UP ||
		    !_ipsec_prof_initiator(PROF_CLI, i))
			continue;
		name = prof[PROF_CLI][i].profilename;
		if (!_ipsec_prof_name_safe(name))
			continue;
		/* checked after a pause, so an attempt still being set up (gateway
		 * name being resolved) shows as CONNECTING instead of being doubled */
		fprintf(fp, "(sleep 10; ipsec status %s 2>/dev/null | grep -qE 'ESTABLISHED|CONNECTING' || ipsec up %s) >/dev/null 2>&1 &\n",
			name, name);
	}
}

/*
 * State a charon leaves behind when it dies or is killed instead of shutting
 * down: its pid files (starter then refuses to start a new one), the routes
 * it installed in table 220 (a "default ... src <LAN address>" route makes the
 * router send its own traffic from the LAN address, which the killswitch
 * rejects and which otherwise leaves the WAN untunnelled), and kernel XFRM
 * policies and SAs (in kernel mode a stale policy for the local subnet
 * swallows LAN traffic into an SA nobody serves). Only run once no charon is
 * left: all of it belongs to charon, which reinstalls what it needs.
 */
static void _ipsec_write_charon_cleanup(FILE *fp)
{
	fprintf(fp,
		"rm -f /var/run/charon.* /var/run/starter.*\n"
		"ip route flush table 220 >/dev/null 2>&1\n"
		"ip xfrm policy flush >/dev/null 2>&1\n"
		"ip xfrm state flush >/dev/null 2>&1\n");
}

/* Stop charon for good: "ipsec stop", then wait for charon and starter to
 * exit (starter itself gives charon ~8 s before SIGKILL), kill what is left,
 * and clean up. A restart that starts while the old charon still runs is how
 * two charon processes end up side by side. */
static void _ipsec_write_charon_stop(FILE *fp)
{
	fprintf(fp,
		"ipsec stop > /dev/null 2>&1\n"
		"n=0\n"
		"while { pidof charon || pidof starter; } >/dev/null 2>&1 && [ $n -lt 10 ]; do sleep 1; n=$((n+1)); done\n"
		"killall -9 charon starter >/dev/null 2>&1\n");
	_ipsec_write_charon_cleanup(fp);
}

/* markers of the wait for the clock, see rc_ipsec_clock_set() */
#define IPSEC_WAIT_CLOCK	FILE_PATH_IPSEC_PRIVATE_DIR "/wait-clock"
#define IPSEC_STARTED_UNSYNCED	FILE_PATH_IPSEC_PRIVATE_DIR "/started-unsynced"
#define IPSEC_CLOCK_FALLBACK	180

static void _ipsec_write_charon_start(FILE *fp)
{
	/* leftovers of a charon that crashed or was killed outside rc */
	fprintf(fp, "if ! pidof charon >/dev/null 2>&1; then\n");
	_ipsec_write_charon_cleanup(fp);
	fprintf(fp, "fi\n");
	fprintf(fp, "ipsec start > /dev/null 2>&1\n");
	/* ready once its stroke socket exists (usually 1-2 s), instead of a
	 * fixed sleep; ipsec commands sent earlier are lost */
	fprintf(fp,
		"n=0\n"
		"while [ ! -S /var/run/charon.ctl ] && [ $n -lt 10 ]; do sleep 1; n=$((n+1)); done\n");
}

/* charon refuses to start without xfrm_user (its kernel netlink socket) */
static void _ipsec_load_modules(void)
{
	modprobe("ah4");
	modprobe("esp4");
	modprobe("ipcomp");
	modprobe("tun");
	modprobe("xfrm4_tunnel");
	modprobe("xfrm_user");
	/* kernel ESP transforms, e.g. authenc(hmac(sha1),cbc(aes)) */
	modprobe("authenc");
	modprobe("cbc");
}

/* set by rc_ipsec_start(), read back by rc_ipsec_set() */
static int charon_start_written;

void rc_ipsec_start(FILE *fp)
{
    if(NULL != fp){
        charon_start_written = 1;
        _ipsec_load_modules();
        _ipsec_write_charon_start(fp);
        /* a charon started before the clock is set is restarted once at
         * the NTP sync (rc_ipsec_clock_set) */
        if (!nvram_get_int("ntp_ready"))
            f_write_string(IPSEC_STARTED_UNSYNCED, "", 0, 0600);
        else
            unlink(IPSEC_STARTED_UNSYNCED);
#if defined(RTCONFIG_QUICKSEC)
		fprintf(fp, "quicksecpm -f /tmp/quicksecpm.xml -O /tmp/quicksecpm.log -d\n");
#endif
    }
    return;
}

void rc_ipsec_down(FILE *fp, int prof_idx, ipsec_prof_type_t prof_type)
{
    if((NULL != fp) && ('\0' != prof[prof_type][prof_idx].profilename[0])){
        fprintf(fp, "ipsec down %s &\n", prof[prof_type][prof_idx].profilename);
    }
    return;
}

void rc_ipsec_restart(FILE *fp)
{
    if(NULL != fp){
        /* stop and start explicitly: "ipsec restart" starts the new charon
         * whether or not the old one is gone */
        _ipsec_load_modules();
        _ipsec_write_charon_stop(fp);
        _ipsec_write_charon_start(fp);
    }
    return;
}

void rc_ipsec_reload(FILE *fp)
{
    if(NULL != fp){
        /* apply ipsec.conf changes: "update" (SIGHUP) adds, replaces or
         * removes only the conns that changed; "reload" deleted and re-added
         * every conn and re-initiated each auto=start one on every call */
        fprintf(fp, "ipsec update > /dev/null 2>&1\n"
        		"sleep 1 > /dev/null 2>&1\n");
    }
#if defined(RTCONFIG_QUICKSEC)
	killall("quicksecpm", SIGHUP);
#endif
	
    return;
}

void rc_ipsec_rereadall(FILE *fp)
{
    if(NULL != fp){
        fprintf(fp, "ipsec rereadall > /dev/null 2>&1\n");
    }
    return;
}

void rc_ipsec_stop(FILE *fp)
{
    if(NULL != fp){
        /*Disabled ipsec*/
        _ipsec_write_charon_stop(fp);
#if defined(RTCONFIG_QUICKSEC)
		//fprintf(fp, "killall quicksecpm\n");
#endif
    }
#if defined(RTCONFIG_QUICKSEC)	
	if (pids("quicksecpm"))
		killall("quicksecpm", SIGTERM);
#endif
    return;
}

int rc_ipsec_ca_fileidx_check()
{
    char awk_cmd[SZ_BUF], str_buf[SZ_MIN];
    FILE *fp = NULL;
    uint32_t file_idx_32bits = 0, i_tmp = 0;
    
	fp = ipsec_script_open(FILE_PATH_CA_CHECK_SH, 0);
	if (!fp)
		return file_idx_32bits;
    
    sprintf(awk_cmd, "awk '{for ( x = 0; x < %d; x++ )"
                     "{ if($1 == x\"_cliKey.pem\")"
                     "{ print x}}}' %s > %s",CA_FILES_MAX_NUM,
                      FILE_PATH_CA_PKI_TEMP, FILE_PATH_CA_TEMP);
    fprintf(fp, "ls %s > %s\n%s\n", FILE_PATH_CA_ETC, 
                                    FILE_PATH_CA_PKI_TEMP, awk_cmd);
    if(NULL != fp){
        fclose(fp);
    }
    //system("."FILE_PATH_CA_CHECK_SH);
	if (ipsec_run_script(FILE_PATH_CA_CHECK_SH) != 0)
		return file_idx_32bits;
	
    fp = fopen(FILE_PATH_CA_TEMP, "r");
    if(NULL == fp){
        return file_idx_32bits;
    }
    memset(str_buf, 0, SZ_MIN);
    while(EOF != fscanf(fp, "%s", str_buf)){
        i_tmp = atoi(str_buf);
        file_idx_32bits |= (uint32_t)(1 << i_tmp);
        memset(str_buf, 0, SZ_MIN);
    }
    if(NULL != fp){
        fclose(fp);
    }
    return file_idx_32bits;
}

int rc_ipsec_ca_fileidx_available_get()
{
    unsigned int idx = 0;
    uint32_t file_idx_32bits = 0;

    file_idx_32bits = rc_ipsec_ca_fileidx_check();
    DBG(("__rc_ipsec_ca_fileidx_available_get:0x%x\n", file_idx_32bits));
    for(idx = 0; idx < CA_FILES_MAX_NUM; idx++){
        if(0 == (file_idx_32bits & (uint32_t)(1 << idx))){
            file_idx_32bits |= (uint32_t)(1 << idx);
            DBG(("file_idx_32bits:0x%x\n", file_idx_32bits));
            return idx;
        }
    }
    return CA_FILES_MAX_NUM;
}

/*return value : ca_file's index*/
int rc_ipsec_ca_txt_parse()
{
    char buf[SZ_BUF];
    char *p_tmp = NULL, *p_buf = NULL; 
    int file_idx = 0;
    /*ca index star from 0*/
    sprintf(buf, "%s", nvram_safe_get("ca_manage_profile"));
    p_buf = &buf[0];
   
    file_idx = rc_ipsec_ca_fileidx_available_get();

    if(CA_FILES_MAX_NUM == file_idx){
        DBG(("ca files reach the maxmum numbers(%d)", file_idx));
        return file_idx;
    }
 
    p_tmp = (char *)&(ca_tab[file_idx].p12_pwd[0]);
    while('>' != *p_buf){
        *p_tmp = *p_buf;
        p_tmp++;
        p_buf++;
    }
    *p_tmp = '\0';
    
    p_tmp = (char *)&(ca_tab[file_idx].ca_txt[0]);
    while('>' != *(++p_buf)){
        *p_tmp = *p_buf;
        p_tmp++;
    }
    *p_tmp = '\0';

    p_tmp = (char *)&(ca_tab[file_idx].san[0]);
    while('\0' != *(++p_buf)){
        *p_tmp = *p_buf;
        p_tmp++;
    }
    *p_tmp = '\0';
    /*to re-parsing root CA cert for server,client cert*/
    p_tmp = (char *)&(ca_tab[file_idx].ca_cert[0]);
    p_buf = (char *)&(ca_tab[file_idx].ca_txt[0]);

    memset(p_tmp, 0, SZ_BUF);
    while('\0' != *p_buf){
        if(('C' == *p_buf) && ('N' == *(p_buf + 1)) && ('=' == *(p_buf + 2))){
            break;
        }
        *p_tmp++ = *p_buf++;
    }

    *p_tmp = '\0';
    return file_idx;
}

int rc_ipsec_ca_gen()
{
    FILE *fp = NULL;
    int file_idx = 0;

	fp = ipsec_script_open(FILE_PATH_CA_GEN_SH, 0);
	if (!fp)
		return -1;
    file_idx = rc_ipsec_ca_txt_parse();
	fprintf(fp,"#%s\numask 077\npki --gen --outform pem > "FILE_PATH_CA_ETC"%d_ca.pem \n"
               "pki --self --in "FILE_PATH_CA_ETC"%d_ca.pem --dn \"%s\""
               " --ca --outform pem > "FILE_PATH_CA_ETC"%d_asusCert.pem\n"
               "pki --gen --outform pem > "FILE_PATH_CA_ETC"%d_svrKey.pem\n"
               "pki --pub --in "FILE_PATH_CA_ETC"%d_svrKey.pem | "
               "pki --issue --cacert "FILE_PATH_CA_ETC"%d_asusCert.pem"
               " --cakey "FILE_PATH_CA_ETC"%d_ca.pem --dn \"%s CN=%s\""
               " --san=%s --outform pem > "FILE_PATH_CA_ETC"%d_svrCert.pem\n"
               "pki --gen --outform pem > "FILE_PATH_CA_ETC"%d_cliKey.pem\n"
               "pki --pub --in "FILE_PATH_CA_ETC"%d_cliKey.pem | "
               "pki --issue --cacert "FILE_PATH_CA_ETC"%d_asusCert.pem"
               " --cakey "FILE_PATH_CA_ETC"%d_ca.pem --dn \"%s CN=@client\" "
               "--san=@client --outform pem > %s%d_cliCert.pem\n"
               "export RANDFILE="FILE_PATH_CA_ETC".rnd\n"
               "openssl pkcs12 -export -inkey %s%d_cliKey.pem "
               " -in %s%d_cliCert.pem -name \"client Cert\" "
               " -certfile %s%d_asusCert.pem -caname \"ASUS Root CA\""
               " -out %s%d_cliCert.p12 -password pass:%s\n",
               FILE_PATH_CA_GEN_SH, file_idx, 
               file_idx, ca_tab[file_idx].ca_txt,
               file_idx,file_idx, file_idx, file_idx,
               file_idx, ca_tab[file_idx].ca_cert, ca_tab[file_idx].san,
               ca_tab[file_idx].san, file_idx, file_idx, file_idx, file_idx,
               file_idx, ca_tab[file_idx].ca_cert, FILE_PATH_CA_ETC, file_idx,
               FILE_PATH_CA_ETC, file_idx, FILE_PATH_CA_ETC, file_idx,
               FILE_PATH_CA_ETC, file_idx, FILE_PATH_CA_ETC, file_idx,
               ca_tab[file_idx].p12_pwd);
    if(NULL != fp){
        fclose(fp);
    }
    return file_idx;
}

void rc_ipsec_ca_import(uint32_t ca_type, FILE *fp)
{
#if 0
    for(i = 1; i <= MAX_PROF_NUM; i++){
        memset(ca_prof_name, 0, sizeof(char) * SZ_MIN);
        sprintf(ca_prof_name, "ipsec_ca_%d", i);
        if(NULL != nvram_safe_get(ca_prof_name)){
            memset(cert_name, 0, sizeof(char) * SZ_MIN);
            sprintf(cert_name, "/tmp/etc/ipsec.d/certs/ipsec_cert_%d.pem", i);
            fp = fopen(cert_name, "w");

            fprintf(fp, "%s", nvram_safe_get(ca_prof_name));
            if(NULL != fp){
                fclose(fp);
            }
        }
    }
#endif
    switch(ca_type){
    case CA_TYPE_CACERT:
    break;
    case CA_TYPE_CERT:
    break;
    case CA_TYPE_PRIVATE_KEY:
    break;
    case CA_TYPE_PKS12:
        /*to get verify code(password)*/
    break;
    }

    return; 
}

void rc_ipsec_cert_import(char *asus_cert, char *ipsec_cli_cert,
                          char *ipsec_cli_key, char *pks12)
{
    char *p_file = NULL;
    char cmd[SZ_BUF], tmp[SZ_MIN];
    if(NULL != asus_cert){
        memset(cmd, 0, sizeof(char) * SZ_BUF);
        sprintf(&cmd[0], "cp -r %s /tmp/etc/ipsec.d/cacerts/", asus_cert);
        system(cmd);
    }
    if(NULL != ipsec_cli_cert){
        memset(cmd, 0, sizeof(char) * SZ_BUF);
        sprintf(&cmd[0], "cp -r %s /tmp/etc/ipsec.d/certs/", ipsec_cli_cert);
        system(cmd);
    }
    if(NULL != ipsec_cli_key){
        memset(cmd, 0, sizeof(char) * SZ_BUF);
        sprintf(&cmd[0], "cp -r %s /tmp/etc/ipsec.d/private/", ipsec_cli_key);
        system(cmd);
    }
    if(NULL != pks12){
        if(NULL != nvram_safe_get("ca_manage_profile")){
            DBG(("pks12:%s", pks12));
            p_file = &tmp[0];
            memset(p_file, '\0', sizeof(char) * SZ_MIN);
            strncpy(p_file, pks12, strlen(pks12) - 4); /*4 : strlen(p12)*/
            sprintf(cmd, "echo %s > "FILE_PATH_CA_ETC"%s.pwd", 
                    nvram_safe_get("ca_manage_profile"), p_file);
            system(cmd);
            memset(cmd, 0, sizeof(char) * SZ_BUF);
            sprintf(&cmd[0], "openssl pkcs12 -in %s%s -clcerts -out "
                             "/tmp/etc/ipsec.d/certs/%s.pem -password pass:%s", 
                             FILE_PATH_CA_ETC, pks12, p_file, 
                             nvram_safe_get("ca_manage_profile"));
            DBG((cmd));
            system(cmd);
            memset(cmd, 0, sizeof(char) * SZ_BUF);
            sprintf(&cmd[0], "openssl pkcs12 -in %s%s -cacerts -out "
                             "/tmp/etc/ipsec.d/cacerts/%s.pem"
                             " -password pass:%s",
                             FILE_PATH_CA_ETC, pks12, p_file,
                             nvram_safe_get("ca_manage_profile"));
            DBG((cmd));
            system(cmd);
            memset(cmd, 0, sizeof(char) * SZ_BUF);
            sprintf(&cmd[0], "openssl pkcs12 -in %s%s -out "
                    "/tmp/etc/ipsec.d/certs/%s.pem -nodes -password pass:%s",
                     FILE_PATH_CA_ETC, pks12, p_file,
                     nvram_safe_get("ca_manage_profile"));
            DBG((cmd));
            system(cmd);
        }
    }
    return;
}

void rc_ipsec_ca_export(char *verify_pwd)
{
    char cmd[SZ_BUF];
    if(NULL != verify_pwd){
        sprintf(&cmd[0], "openssl pkcs12 -export -inkey ipsec_cliKey.pem "
                " -in ipsec_cliCert.pem -name \"IPSEC client\" "
                " -certfile asusCert.pem -caname \"ASUS Root CA\""
                " -out ipsec_cliCert.p12");
        system(cmd);
        system(verify_pwd);
    }
    return;
}

static int ipsec_cert_hostname_valid(const char *hostname)
{
	size_t length = strnlen(hostname, 64), offset, label = 0;

	if (length == 0 || length > 63)
		return 0;
	for (offset = 0; offset < length; offset++) {
		unsigned char value = hostname[offset];
		if (value == '.') {
			if (label == 0 || hostname[offset - 1] == '-')
				return 0;
			label = 0;
		} else {
			if (!((value >= 'a' && value <= 'z') ||
				  (value >= 'A' && value <= 'Z') ||
				  (value >= '0' && value <= '9') || value == '-'))
				return 0;
			if (label == 0 && value == '-')
				return 0;
			if (++label > 63)
				return 0;
		}
	}
	return hostname[length - 1] != '-';
}

void rc_ipsec_gen_cert(int skip_checking)
{
    FILE *fp = NULL;
    struct utsname uts;
	struct in_addr address;
    char device_cn[64] = {0};
    char ddns_name[128] = {0}, remote_id[128] = {0}, prefix[16] = {0};
    int ca_lifetime = 2200;

	if (ipsec_secure_dirs() < 0)
		return;
    if((skip_checking == 0) && check_if_file_exist(FILE_PATH_CA_ETC FILE_NAME_CERT_PEM)&&check_if_file_exist(FILE_PATH_CA_ETC FILE_NAME_SVR_PRIVATE_KEY)&&check_if_file_exist(FILE_PATH_CA_ETC FILE_NAME_SVR_CERT_PEM)){
        DBG(("CA files are ready there.\n"));
        return;
    }

    if((skip_checking == 0) && (!nvram_match("ntp_ready", "1")))
    {
        DBG(("NTP is not synced yet, skip generating CA files.\n"));
        logmessage("ipsec", "NTP is not synced yet, skip generating CA files.\n");
        return;
    }

    DBG(("Generate CA files.\n"));
    uname(&uts);
    snprintf(device_cn, sizeof(device_cn), "%s", uts.nodename);
    if(strlen(device_cn) == 0){
        snprintf(device_cn, sizeof(device_cn), "%s", nvram_safe_get("odmpid"));
        if(strlen(device_cn) == 0)
        {
            snprintf(device_cn, sizeof(device_cn), "%s", nvram_safe_get("productid"));
        }
    }
    if (!ipsec_cert_hostname_valid(device_cn))
        strlcpy(device_cn, "ASUS", sizeof(device_cn));

    if(nvram_get_int("ipsec_ca_lifetime") > 0){
        ca_lifetime = nvram_get_int("ipsec_ca_lifetime");
    }

    if(nvram_match("ddns_enable_x", "1"))
    {
		const char *hostname = nvram_safe_get("ddns_hostname_x");
		if (ipsec_cert_hostname_valid(hostname))
			strlcpy(ddns_name, hostname, sizeof(ddns_name));
		else
			logmessage("ipsec", "Invalid DDNS hostname, using WAN IPv4 address for certificate.");
    }

    if(strlen(ddns_name) == 0 )
    {
        snprintf(prefix, sizeof(prefix), "wan%d_", get_active_wan_unit());
        snprintf(remote_id, sizeof(remote_id), "%s", nvram_pf_safe_get(prefix, "ipaddr"));
	if(inet_pton(AF_INET, remote_id, &address) != 1){
            DBG(("[Error]wan ip is not set yet, no any CAs will be created.\n"));
            return;
        }
    }else
        strlcpy(remote_id, ddns_name, sizeof(remote_id));

	fp = ipsec_script_open(FILE_PATH_CA_ETC"generate.sh", 0);
	if (!fp)
		return;
    if(NULL != fp){
		fprintf(fp, "#!/bin/sh\numask 077\n\n");
        fprintf(fp, "pki --gen --size 2048 --outform pem > %s%s\n"
                    "pki --self --in %s%s --dn \"C=TW,O=ASUS,CN=ASUS %s Root CA\" --ca --lifetime %d --outform pem > %s%s\n"
                    "pki --gen --size 2048 --outform pem > %s%s\n"
                    "pki --pub --in %s%s | pki --issue --flag serverAuth --cacert %s%s --cakey %s%s --dn \"C=TW,O=ASUS,CN=%s\" --san=\"%s\" --lifetime %d --outform pem > %s%s\n\n"
                    "openssl x509 -in %s%s -outform der -out %s%s\n\n",
                    FILE_PATH_CA_ETC, FILE_NAME_CA_PRIVATE_KEY,
                    FILE_PATH_CA_ETC, FILE_NAME_CA_PRIVATE_KEY, trimNL(device_cn), ca_lifetime, FILE_PATH_CA_ETC, FILE_NAME_CERT_PEM,
                    FILE_PATH_CA_ETC, FILE_NAME_SVR_PRIVATE_KEY,
                    FILE_PATH_CA_ETC, FILE_NAME_SVR_PRIVATE_KEY, FILE_PATH_CA_ETC, FILE_NAME_CERT_PEM, FILE_PATH_CA_ETC, FILE_NAME_CA_PRIVATE_KEY, remote_id, remote_id, ca_lifetime, FILE_PATH_CA_ETC, FILE_NAME_SVR_CERT_PEM,
                    FILE_PATH_CA_ETC, FILE_NAME_CERT_PEM, FILE_PATH_CA_ETC, FILE_NAME_CERT_DER
                    );
        fclose(fp);
    }
	ipsec_run_script(FILE_PATH_CA_ETC"generate.sh");
    /* 0:nvram 1:openvpn 2:ipsec 3:usericon */
	if(check_if_file_exist(FILE_PATH_CA_ETC FILE_NAME_CERT_PEM)&&check_if_file_exist(FILE_PATH_CA_ETC FILE_NAME_SVR_PRIVATE_KEY)&&check_if_file_exist(FILE_PATH_CA_ETC FILE_NAME_SVR_CERT_PEM)){
		DBG(("CA files are generated properly.\n"));
		logmessage("ipsec", "CA files are generated properly.\n");
	}
	else
	{
		DBG(("CA files are not generated properly.\n"));
		logmessage("ipsec", "CA files are not generated properly.\n");
	}
}

void rc_ipsec_ca_init( )
{
    FILE *fp = NULL;

	fp = ipsec_script_open(FILE_PATH_CA_ETC"ca_init.sh", 0);
	if (!fp)
		return;
    if(NULL != fp){
		fprintf(fp, "#!/bin/sh\numask 077\n\n");
        fprintf(fp, "cp -r %sasusCert.pem /tmp/etc/ipsec.d/cacerts/\n"
                    "cp -r %ssvrCert.pem /tmp/etc/ipsec.d/certs/\n"
					"cp -r %ssvrKey.pem /tmp/etc/ipsec.d/private/\n"
					"chmod 0600 /tmp/etc/ipsec.d/private/svrKey.pem\n",
                    FILE_PATH_CA_ETC, FILE_PATH_CA_ETC, FILE_PATH_CA_ETC);
        fclose(fp);
    }
	ipsec_run_script(FILE_PATH_CA_ETC"ca_init.sh");
}

void rc_ipsec_conf_default_init()
{
	FILE *fp;

	fp = ipsec_config_open("/etc/ipsec.conf", 0);
	if (fp == NULL)
		return;

	/* default */
	fprintf(fp,
		"config setup\n"
		"conn %%default\n"
		"	ikelifetime=60m\n"
		"	keylife=20m\n"
		"	rekeymargin=3m\n"
		"	keyingtries=1\n"
		"	keyexchange=ike\n"
		"\n");

	fclose(fp);
}

void rc_ipsec_psk_xauth_rw_init()
{
	FILE *fp;

	if (!nvram_get_int("ipsec_server_ikev1_enable"))
		return;

	fp = ipsec_config_open("/etc/ipsec.conf", 1);
	if (fp == NULL)
		return;

	/* also supports iOS PSK and Shrew on Windows */
	fprintf(fp,
		"conn android_xauth_psk\n"
		"	keyexchange=ikev1\n"
		"	left=%%defaultroute\n"
		"	leftauth=psk\n"
		"	leftsubnet=0.0.0.0/0\n"
		"	right=%%any\n"
		"	rightauth=psk\n"
		"	rightauth2=xauth\n"
		"	rightsourceip=10.2.1.0/24\n"
		"	auto=add\n"
		"\n");

	fclose(fp);
}

void rc_ipsec_secrets_set()
{
	char ipsec_client_list_name[SZ_MIN] = {0}, buf[SZ_MAX] = {0}, s_tmp[SZ_MAX] = {0};
	char auth2meth[SZ_MIN] = {0};
#ifdef RTCONFIG_INSTANT_GUARD
	char ig_client_list[1024] = {0}, ig_client_buf[128] = {0};
	char *desc = NULL, *ts = NULL, *active = NULL;
#endif
	char ipsec_client_list_buf[1024] = {0}, ig_client_list_tmp[1024] = {0};
	char *name = NULL, *passwd = NULL;
	char word[1024] = {0}, *word_next = NULL;
	int i,prof_count = 0, unit;
	FILE *fp = NULL;
	//char word[80], *next;
	char tmp[100], prefix[] = "wanXXXXXXXXXX_";
	fp = ipsec_config_open("/tmp/etc/ipsec.secrets", 0);
	if(!fp)
	{
		DBG(("Cannot open ipsec.secrets!\n"));
		return;
	}
	fprintf(fp,"#/etc/ipsec.secrets\n\n");

	for(prof_count = PROF_CLI; prof_count < PROF_ALL; prof_count++){
		for(i = 0; i < MAX_PROF_NUM; i++){
			if(IPSEC_CONN_EN_DOWN != prof[prof_count][i].ipsec_conn_en){
				if((0 != strcmp(prof[prof_count][i].auth_method_key, "null")) &&
					('\0' != prof[prof_count][i].auth_method_key[0]) &&
					((1 == prof[prof_count][i].auth_method) || (0 == prof[prof_count][i].auth_method))){
					if(strcmp(prof[prof_count][i].local_public_interface,"wan") == 0){
						strcpy(prof[prof_count][i].local_pub_ip,nvram_safe_get("wan0_ipaddr"));
					}
					else if(strcmp(prof[prof_count][i].local_public_interface,"wan2") == 0){
						strcpy(prof[prof_count][i].local_pub_ip,nvram_safe_get("wan1_ipaddr"));
					}
					else if(strcmp(prof[prof_count][i].local_public_interface,"lan") == 0 ||
						strcmp(prof[prof_count][i].local_public_interface,"dsl") == 0){
						unit = get_wanunit_by_type(strcmp(prof[prof_count][i].local_public_interface,"dsl") == 0 ?
							WANS_DUALWAN_IF_DSL : WANS_DUALWAN_IF_LAN);
						prof[prof_count][i].local_pub_ip[0] = '\0';
						if(unit >= WAN_UNIT_FIRST && unit < WAN_UNIT_MAX){
							wan_prefix(unit, prefix);
							strcpy(prof[prof_count][i].local_pub_ip,nvram_safe_get(strcat_r(prefix, "ipaddr", tmp)));
						}
					}
					else if(strcmp(prof[prof_count][i].local_public_interface,"usb") == 0) {
						for(unit = WAN_UNIT_FIRST; unit < WAN_UNIT_MAX; ++unit){
							if (dualwan_unit__usbif(unit)) {
								wan_prefix(unit, prefix);
								strcpy(prof[prof_count][i].local_pub_ip,nvram_safe_get(strcat_r(prefix, "ipaddr", tmp)));
								break;
							}
						}
					}
					else{
						strcpy(prof[prof_count][i].local_pub_ip,nvram_safe_get("lan_ipaddr"));
					}
					fprintf(fp,"\n %s : %s %s\n\n"
						/*fprintf(fp,"\n %s %s : %s %s\n\n"
						, ((0 == strcmp(prof[prof_count][i].local_id, "null") ||
						('\0' == prof[prof_count][i].local_id[0])) ?
						((('\0' == prof[prof_count][i].local_pub_ip[0]) ||
						('n' == prof[prof_count][i].local_pub_ip[0])) ? "\%any" :
						prof[prof_count][i].local_pub_ip ) : prof[prof_count][i].local_id)*/
						, ((0 == strcmp(prof[prof_count][i].remote_id, "null") ||
						('\0' == prof[prof_count][i].remote_id[0])) ?
						((('\0' == prof[prof_count][i].remote_gateway[0]) ||
						('n' == prof[prof_count][i].remote_gateway[0])) ? "\%any" :
						prof[prof_count][i].remote_gateway) : prof[prof_count][i].remote_id)
						, ((0 == prof[prof_count][i].auth_method) ? "RSA" : "PSK")
						, prof[prof_count][i].auth_method_key);
				}
				/*second-factor auth*/
				if((IKE_TYPE_V1 == prof[prof_count][i].ike) &&
				(IPSEC_AUTH2_TYP_CLI == prof[prof_count][i].xauth)){
					fprintf(fp, "#cli[%d]\n %s : XAUTH %s\n", i, prof[prof_count][i].xauth_account
							, prof[prof_count][i].xauth_password);
				}else if((IKE_TYPE_V2 == prof[prof_count][i].ike) &&
						(IPSEC_AUTH2_TYP_CLI == prof[prof_count][i].xauth)){
					fprintf(fp, "#cli[%d]\n %s : EAP %s\n", i, prof[prof_count][i].xauth_account
							, prof[prof_count][i].xauth_password);
				}

				memset(ipsec_client_list_name, 0, sizeof(char) * SZ_MIN);
				snprintf(ipsec_client_list_name, sizeof(ipsec_client_list_name), "ipsec_client_list_%d", i+1);
#ifdef RTCONFIG_INSTANT_GUARD
				if(nvram_get_int("ipsec_ig_enable") == 1)
				{
					strlcpy(ig_client_list, nvram_safe_get("ig_client_list"), sizeof(ig_client_list));
				}
#endif
				//if(NULL != nvram_safe_get(ipsec_client_list_name)){
				if(strlen(nvram_safe_get(ipsec_client_list_name)) > 0
#ifdef RTCONFIG_INSTANT_GUARD
				|| strlen(ig_client_list) > 0
#endif
				){
					memset(buf, 0, sizeof(char) * SZ_MAX);
					memset(s_tmp, 0, sizeof(char) * SZ_MAX);
					memset(ipsec_client_list_buf, 0, sizeof(ipsec_client_list_buf));

					if((VPN_TYPE_HOST_NET == prof[prof_count][i].vpn_type) &&
						(prof[prof_count][i].ike == IKE_TYPE_V2) &&
						(prof[prof_count][i].auth_method == 0)){
						snprintf(s_tmp, sizeof(s_tmp), ": RSA %s\n", prof[prof_count][i].leftkey);
					}

					if(nvram_get_int("ipsec_server_enable") == 1){
						strlcpy(buf, nvram_safe_get(ipsec_client_list_name), sizeof(buf));
						foreach_60(word,buf, word_next){
							if((vstrsep(word, ">", &name, &passwd)) != 2)
								continue;

							snprintf(ipsec_client_list_buf, sizeof(ipsec_client_list_buf), "\n%s : %s %s"
									, name, (IKE_TYPE_V2 == prof[prof_count][i].ike) ? "EAP" : "XAUTH", passwd);
							strlcat(s_tmp, ipsec_client_list_buf, sizeof(s_tmp));
						}
					}
#ifdef RTCONFIG_INSTANT_GUARD
					if(nvram_get_int("ipsec_ig_enable") == 1){
						strlcpy(ig_client_list, nvram_safe_get("ig_client_list"), sizeof(ig_client_list));
						memset(ig_client_list_tmp, 0, sizeof(ig_client_list_tmp));
						memset(ig_client_buf, 0, sizeof(ig_client_buf));
						foreach_60(word, ig_client_list, word_next){
							if((vstrsep(word, ">", &name, &passwd, &desc, &ts, &active)) != 5)
								continue;
							if(active != NULL && !strcmp(active, "1")){
								snprintf(ig_client_buf, sizeof(ig_client_buf), "\n%s : %s %s"
										, name, (IKE_TYPE_V2 == prof[prof_count][i].ike) ? "EAP" : "XAUTH", passwd);
								strlcat(ig_client_list_tmp, ig_client_buf, sizeof(ig_client_list_tmp));
							}
						}
					}
#endif
					fprintf(fp, "\n#ipsec_client_list_%d\n\n%s%s\n", i+1, s_tmp, ig_client_list_tmp);
				}
			}
		}
	}
	if(NULL != fp){
		fclose(fp);
	}
	return;
}

void ipsec_conf_local_set(FILE *fp, int prof_idx, ipsec_prof_type_t prof_type)
{
	char left_ipaddr[16];
	char tmp_str[16];
	int unit = 0;
	char word[80], *next;
	/*char lan_class[32];
	
	ip2class(nvram_safe_get("lan_ipaddr"), nvram_safe_get("lan_netmask"), lan_class);
	if(0 != strcmp(prof[prof_type][prof_idx].local_subnet,lan_class))
		strcpy(prof[prof_type][prof_idx].local_subnet,lan_class);*/
	
	left_ipaddr[0]='\0';
	if(0 == strcmp(prof[prof_type][prof_idx].local_public_interface, "wan")){
		if(ipv6_enabled())
			strcpy(left_ipaddr, "");	
		else
		strcpy(left_ipaddr, nvram_safe_get("wan0_ipaddr"));
	}
	else if(0 == strcmp(prof[prof_type][prof_idx].local_public_interface, "wan2")){
		strcpy(left_ipaddr, nvram_safe_get("wan1_ipaddr"));
	}
	else if(0 == strcmp(prof[prof_type][prof_idx].local_public_interface, "lan") ||
		0 == strcmp(prof[prof_type][prof_idx].local_public_interface, "dsl")){
		unit = get_wanunit_by_type(strcmp(prof[prof_type][prof_idx].local_public_interface, "dsl") == 0 ?
			WANS_DUALWAN_IF_DSL : WANS_DUALWAN_IF_LAN);
		if(unit >= WAN_UNIT_FIRST && unit < WAN_UNIT_MAX){
			snprintf(tmp_str, sizeof(tmp_str), "wan%d_ipaddr", unit);
			snprintf(left_ipaddr, sizeof(left_ipaddr), "%s", nvram_safe_get(tmp_str));
		}
	}
	else if(0 == strcmp(prof[prof_type][prof_idx].local_public_interface, "usb")){
		tmp_str[0]='\0';
		foreach(word, nvram_safe_get("wan_ifnames"), next) {
			if (0 == strcmp(word,"usb")){
				break;
			}
			unit ++;
		}
		snprintf(tmp_str, sizeof(tmp_str), "wan%d_ipaddr", unit);
		snprintf(left_ipaddr, sizeof(left_ipaddr), "%s", nvram_safe_get(tmp_str));
	}
	
	if(0 != strlen(left_ipaddr) && 0 != strcmp(left_ipaddr,"0.0.0.0"))
		fprintf(fp, "  left=%s\n  #receive web value#left=%s\n", left_ipaddr, prof[prof_type][prof_idx].local_pub_ip);
	else
		fprintf(fp, "  left=%%defaultroute\n  #receive web value#left=%s\n", prof[prof_type][prof_idx].local_pub_ip);
	
	
	if (VPN_TYPE_HOST_NET_CLI == prof[prof_type][prof_idx].vpn_type) {
		fprintf(fp, "  leftsourceip=%%config4,%%config6\n");
		fprintf(fp, "  leftupdown=\"%s %d %u\"\n", FILE_PATH_IPSEC_UPDOWN, prof_idx + 1, prof[prof_type][prof_idx].vpn_type);
	}
	else if ( (VPN_TYPE_NET_NET_CLI == prof[prof_type][prof_idx].vpn_type)
			|| (VPN_TYPE_NET_NET_SVR == prof[prof_type][prof_idx].vpn_type)
			|| (VPN_TYPE_NET_NET_PEER == prof[prof_type][prof_idx].vpn_type)
	) {
		fprintf(fp, "  leftsubnet=%s\n", prof[prof_type][prof_idx].local_subnet);
		fprintf(fp, "  leftupdown=\"%s %d %u\"\n", FILE_PATH_IPSEC_UPDOWN, prof_idx + 1, prof[prof_type][prof_idx].vpn_type);
	}
	else {
	fprintf(fp, "  leftsubnet=%s\n"
                "  leftfirewall=%s\n  #interface=%s\n"
                , (VPN_TYPE_HOST_NET == prof[prof_type][prof_idx].vpn_type) ?
                  "0.0.0.0/0" : prof[prof_type][prof_idx].local_subnet
                , (VPN_TYPE_HOST_NET != prof[prof_type][prof_idx].vpn_type &&
                   ((VPN_TYPE_NET_NET_CLI == prof[prof_type][prof_idx].vpn_type) ||
                    (prof[prof_type][prof_idx].traversal == 1))) ? "yes" : "no"
                , prof[prof_type][prof_idx].local_public_interface
           );
    }
    if((0 != prof[prof_type][prof_idx].local_port) && (nvram_get_int("ipsec_isakmp_port") != prof[prof_type][prof_idx].local_port) &&
       (nvram_get_int("ipsec_nat_t_port") != prof[prof_type][prof_idx].local_port)){
        fprintf(fp, "  leftprotoport=17/%d\n", prof[prof_type][prof_idx].local_port);
    }
    if(IKE_TYPE_AUTO != prof[prof_type][prof_idx].ike){
        fprintf(fp, "  leftauth=%s\n"
                , (prof[prof_type][prof_idx].auth_method == 1) ? "psk" :
                   ((prof[prof_type][prof_idx].ike == IKE_TYPE_V2) ?
                     prof[prof_type][prof_idx].leftauth_method : "pubkey")
               );
    }
    if((VPN_TYPE_NET_NET_CLI == prof[prof_type][prof_idx].vpn_type) &&
       (prof[prof_type][prof_idx].ike == IKE_TYPE_V1) && 
       (IPSEC_AUTH2_TYP_DIS != prof[prof_type][prof_idx].xauth)){
        fprintf(fp, "  rightauth2=xauth\n");
    }else if((VPN_TYPE_NET_NET_CLI == prof[prof_type][prof_idx].vpn_type) &&
       (prof[prof_type][prof_idx].ike == IKE_TYPE_V2) && 
       (IPSEC_AUTH2_TYP_DIS != prof[prof_type][prof_idx].xauth)){
        fprintf(fp, "  rightauth2=%s\n", prof[prof_type][prof_idx].rightauth2_method);
    }
	else if((VPN_TYPE_HOST_NET_CLI == prof[prof_type][prof_idx].vpn_type)
		&& (IKE_TYPE_V1 == prof[prof_type][prof_idx].ike)
		&& (IPSEC_AUTH2_TYP_DIS != prof[prof_type][prof_idx].xauth)
		){
		fprintf(fp, "  leftauth2=xauth\n");
	}
    if((0 != strcmp(prof[prof_type][prof_idx].local_id, "null")) && 
       ('\0' != prof[prof_type][prof_idx].local_id[0])){
        fprintf(fp, "  leftid=%s\n", prof[prof_type][prof_idx].local_id);
    }
	
    if((VPN_TYPE_HOST_NET == prof[prof_type][prof_idx].vpn_type) &&
       (prof[prof_type][prof_idx].ike == IKE_TYPE_V2) &&
       (prof[prof_type][prof_idx].auth_method == 0)){
        fprintf(fp, "  leftcert=%s\n", prof[prof_type][prof_idx].leftcert);
    }
    if((VPN_TYPE_HOST_NET == prof[prof_type][prof_idx].vpn_type) &&
       (prof[prof_type][prof_idx].ike == IKE_TYPE_V2) &&
       (prof[prof_type][prof_idx].auth_method == 0)){
        fprintf(fp, "  #leftsendcert is the key point for iOS devices\n");
        fprintf(fp, "  leftsendcert=%s\n", prof[prof_type][prof_idx].leftsendcert);
    }
    if((VPN_TYPE_HOST_NET == prof[prof_type][prof_idx].vpn_type) &&
       (prof[prof_type][prof_idx].ike == IKE_TYPE_V2) &&
       (prof[prof_type][prof_idx].auth_method == 0)){
        fprintf(fp, "  eap_identity=%s\n", prof[prof_type][prof_idx].eap_identity);
    }

    return;
}

void ipsec_conf_remote_set(FILE *fp, int prof_idx, ipsec_prof_type_t prof_type)
{
    if((VPN_TYPE_NET_NET_SVR == prof[prof_type][prof_idx].vpn_type) || 
       (VPN_TYPE_HOST_NET == prof[prof_type][prof_idx].vpn_type)){
        fprintf(fp, "  right=%%any\n");
    }else{
        fprintf(fp, "  right=%s\n", prof[prof_type][prof_idx].remote_gateway);
    }

    if((0 != prof[prof_type][prof_idx].remote_port) && (nvram_get_int("ipsec_isakmp_port") != prof[prof_type][prof_idx].remote_port) 
        && (nvram_get_int("ipsec_nat_t_port") != prof[prof_type][prof_idx].remote_port)){
        fprintf(fp, "  rightprotoport=17/%d\n", prof[prof_type][prof_idx].remote_port);
    }

    if(VPN_TYPE_HOST_NET != prof[prof_type][prof_idx].vpn_type){
        fprintf(fp, "  rightsubnet=%s\n",prof[prof_type][prof_idx].remote_subnet);
    }
    if(IKE_TYPE_AUTO != prof[prof_type][prof_idx].ike){
        fprintf(fp, "  rightauth=%s\n"
                  , (prof[prof_type][prof_idx].auth_method == 1) ? "psk" :
                     ((prof[prof_type][prof_idx].ike == IKE_TYPE_V2) ?
                     prof[prof_type][prof_idx].rightauth2_method : "pubkey")
               );
    }
    if(((VPN_TYPE_NET_NET_SVR == prof[prof_type][prof_idx].vpn_type) ||
        (VPN_TYPE_HOST_NET == prof[prof_type][prof_idx].vpn_type)) &&
       (prof[prof_type][prof_idx].ike == IKE_TYPE_V1) && 
       (IPSEC_AUTH2_TYP_DIS != prof[prof_type][prof_idx].xauth)){
        fprintf(fp, "  rightauth2=xauth\n");
    }else if(((VPN_TYPE_NET_NET_SVR == prof[prof_type][prof_idx].vpn_type) ||
        (VPN_TYPE_HOST_NET == prof[prof_type][prof_idx].vpn_type)) &&
       (prof[prof_type][prof_idx].ike == IKE_TYPE_V2) &&
       (IPSEC_AUTH2_TYP_DIS != prof[prof_type][prof_idx].xauth)){
        fprintf(fp, "  rightauth2=%s\n", prof[prof_type][prof_idx].rightauth2_method);
    }
    if(VPN_TYPE_HOST_NET == prof[prof_type][prof_idx].vpn_type){
        if((0 != strcmp(prof[prof_type][prof_idx].virtual_subnet, "null")) &&
           ('\0' != prof[prof_type][prof_idx].virtual_subnet[0])){
            fprintf(fp, "#sourceip_en=%s\n  rightsourceip=%s\n"
                 , prof[prof_type][prof_idx].virtual_ip_en, prof[prof_type][prof_idx].virtual_subnet);
	    fprintf(fp, "  rightdns=%s\n", nvram_safe_get("lan_ipaddr"));
        }
    }
    if((0 != strcmp(prof[prof_type][prof_idx].remote_id, "null")) &&
       ('\0' != prof[prof_type][prof_idx].remote_id[0])){
        fprintf(fp, "  rightid=%s\n", prof[prof_type][prof_idx].remote_id);
    }
	
    return;
}

char* get_ike_esp_bit_convert(char *str, int size, int maxNum, int n, int type)
{
	int i;
	char tmpStr[32];
	size_t curLen, entryLen;
	memset(str, 0, size);
	for(i = 0; i < maxNum; i++){
		if((n >> i) & 0x1 ){
			if(type == FLAG_IKE_ENCRYPT)
				snprintf(tmpStr, sizeof(tmpStr), "-%s", encryp[i]);
			else if(type == FLAG_ESP_HASH)
				snprintf(tmpStr, sizeof(tmpStr), "-%s", hash[i]);
			else if(type == FLAG_DH_GROUP)
				snprintf(tmpStr, sizeof(tmpStr), "-%s", dh_group[i]);
			else
				continue;
			curLen = strlen(str);
			entryLen = strlen(tmpStr);
			if(curLen + entryLen + 1 < (size_t)size)
				strcat(str, tmpStr);
		}
	}
	return str;
}
static void ipsec_proposal_append(char *str, int size, const char *entry)
{
	size_t curLen = strlen(str), entryLen = strlen(entry);

	if(curLen + entryLen + 1 < (size_t)size)
		strcat(str, entry);
}

/*
 * Build an ike= or esp= proposal list from the GUI bitmasks.
 * Classic ciphers: cipher-integrity[-dh]. AEAD ciphers carry their own
 * integrity: for IKE the hash selection becomes the PRF (cipher-prfX-dh),
 * for ESP it is ignored (cipher[-dh]).
 */
char* get_ike_esp_bit_convert1(char *str, int size, int n1, int n2, int n3, int esp)
{
	int i,j,k;
	char tmpStr[SZ_64BUF];
	memset(str, 0, size);
	memset(tmpStr, 0, sizeof(tmpStr));
	for(i = 0; i < ENCRYPTION_TYPE_MAX_NUM; i++){
		if(!((n1 >> i) & 0x1))
			continue;
		if(ipsec_encr_is_aead(i)){
			if(esp){
				if(n3 != 0){
					for(k = 0; k < DH_GROUP_MAX_NUM; k++){
						if((n3 >> k) & 0x1){
							snprintf(tmpStr, sizeof(tmpStr), ",%s-%s", encryp[i], dh_group[k]);
							ipsec_proposal_append(str, size, tmpStr);
						}
					}
				}
				else{
					snprintf(tmpStr, sizeof(tmpStr), ",%s", encryp[i]);
					ipsec_proposal_append(str, size, tmpStr);
				}
				continue;
			}
			for(j = 0; j < HASH_TYPE_MAX_NUM; j++){
				if(!((n2 >> j) & 0x1))
					continue;
				for(k = 0; k < DH_GROUP_MAX_NUM; k++){
					if((n3 >> k) & 0x1){
						snprintf(tmpStr, sizeof(tmpStr), ",%s-prf%s-%s", encryp[i], hash[j], dh_group[k]);
						ipsec_proposal_append(str, size, tmpStr);
					}
				}
			}
			continue;
		}
		for(j = 0; j < HASH_TYPE_MAX_NUM; j++){
			if(n3 !=0){
				for(k = 0; k < DH_GROUP_MAX_NUM; k++){
					if(((n1 >> i) & 0x1) && ((n2 >> j) & 0x1) && ((n3 >> k) & 0x1)){
						snprintf(tmpStr, sizeof(tmpStr), ",%s-%s-%s", encryp[i], hash[j], dh_group[k]);
						ipsec_proposal_append(str, size, tmpStr);
					}
				}
			}
			else{
				if(((n1 >> i) & 0x1) && ((n2 >> j) & 0x1)){
					snprintf(tmpStr, sizeof(tmpStr), ",%s-%s", encryp[i], hash[j]);
					ipsec_proposal_append(str, size, tmpStr);
				}
			}
		}
	}
	return str;
}

void ipsec_conf_phase1_set(FILE *fp, int prof_idx, ipsec_prof_type_t prof_type)
{
	char str[IKE_PROPOSAL_BUF_SZ];
	memset(str, 0, sizeof(str));
    fprintf(fp, "  ikelifetime=%d\n", prof[prof_type][prof_idx].keylife_p1);
	fprintf(fp, "  ike=%s!\n", get_ike_esp_bit_convert1(str, sizeof(str), prof[prof_type][prof_idx].encryption_p1_ext, prof[prof_type][prof_idx].hash_p1_ext, prof[prof_type][prof_idx].dh_group, 0) + 1);
	//fprintf(fp, "  ike=%s", get_ike_esp_bit_convert(str, sizeof(str), ENCRYPTION_TYPE_MAX_NUM, prof[prof_type][prof_idx].encryption_p1_ext, FLAG_IKE_ENCRYPT) + 1);
	//fprintf(fp, "%s", get_ike_esp_bit_convert(str, sizeof(str), HASH_TYPE_MAX_NUM, prof[prof_type][prof_idx].hash_p1_ext, FLAG_ESP_HASH));
	//fprintf(fp, "%s\n", get_ike_esp_bit_convert(str, sizeof(str), DH_GROUP_MAX_NUM, prof[prof_type][prof_idx].dh_group, FLAG_DH_GROUP));

    /*if((ENCRYPTION_TYPE_MAX_NUM != prof[prof_type][prof_idx].encryption_p1) &&
       (HASH_TYPE_MAX_NUM != prof[prof_type][prof_idx].hash_p1)){
        fprintf(fp,"  ike=%s-%s-%s\n", encryp[prof[prof_type][prof_idx].encryption_p1]
                  , hash[prof[prof_type][prof_idx].hash_p1], dh_group[DH_GROUP_14]);
    } else if((ENCRYPTION_TYPE_MAX_NUM == prof[prof_type][prof_idx].encryption_p1) && 
              (HASH_TYPE_MAX_NUM != prof[prof_type][prof_idx].hash_p1)){
        fprintf(fp,"  ike=%s-%s-%s,%s-%s-%s!\n", encryp[ENCRYPTION_TYPE_AES128]
                  , hash[prof[prof_type][prof_idx].hash_p1], dh_group[DH_GROUP_14]
                  , encryp[ENCRYPTION_TYPE_3DES]
                  , hash[prof[prof_type][prof_idx].hash_p1], dh_group[DH_GROUP_14]);
    } else if((ENCRYPTION_TYPE_MAX_NUM != prof[prof_type][prof_idx].encryption_p1) && 
              (HASH_TYPE_MAX_NUM == prof[prof_type][prof_idx].hash_p1)){
        fprintf(fp,"  ike=%s-%s-%s,%s-%s-%s!\n", encryp[prof[prof_type][prof_idx].encryption_p1]
                  , hash[HASH_TYPE_SHA1], dh_group[DH_GROUP_14]
                  , encryp[prof[prof_type][prof_idx].encryption_p1]
                  , hash[HASH_TYPE_SHA256], dh_group[DH_GROUP_14]);
    }*/
    return;
}

void ipsec_conf_phase2_set(FILE *fp, int prof_idx, ipsec_prof_type_t prof_type)
{
	char str[IKE_PROPOSAL_BUF_SZ];
	int encryption = prof[prof_type][prof_idx].encryption_p2_ext;

	/* kernel data path: no AEAD ESP transforms, offer the CBC ciphers only */
	if ((encryption & IPSEC_ESP_CBC_BITS) && ipsec_kernel_mode())
		encryption &= IPSEC_ESP_CBC_BITS;
    fprintf(fp, "  keylife=%d\n", prof[prof_type][prof_idx].keylife_p2);
	fprintf(fp, "  esp=%s!\n", get_ike_esp_bit_convert1(str, sizeof(str), encryption, prof[prof_type][prof_idx].hash_p2_ext, prof[prof_type][prof_idx].pfs_group, 1) + 1);
	//fprintf(fp, "  esp=%s", get_ike_esp_bit_convert(str, sizeof(str), ENCRYPTION_TYPE_MAX_NUM, prof[prof_type][prof_idx].encryption_p2_ext, FLAG_IKE_ENCRYPT) + 1);
	//fprintf(fp, "%s\n", get_ike_esp_bit_convert(str, sizeof(str), HASH_TYPE_MAX_NUM, prof[prof_type][prof_idx].hash_p2_ext, FLAG_ESP_HASH));

    /*if((ENCRYPTION_TYPE_MAX_NUM != prof[prof_type][prof_idx].encryption_p2) && 
       (HASH_TYPE_MAX_NUM != prof[prof_type][prof_idx].hash_p2)){
        fprintf(fp,"  esp=%s-%s\n", encryp[prof[prof_type][prof_idx].encryption_p2]
                  , hash[prof[prof_type][prof_idx].hash_p2]);
    } else if((ENCRYPTION_TYPE_MAX_NUM == prof[prof_type][prof_idx].encryption_p2) &&
              (HASH_TYPE_MAX_NUM != prof[prof_type][prof_idx].hash_p2)){
        fprintf(fp,"  esp=%s-%s,%s-%s!\n", encryp[ENCRYPTION_TYPE_AES128]
                  , hash[prof[prof_type][prof_idx].hash_p2]
                  , encryp[ENCRYPTION_TYPE_3DES]
                  , hash[prof[prof_type][prof_idx].hash_p2]);
    } else if((ENCRYPTION_TYPE_MAX_NUM != prof[prof_type][prof_idx].encryption_p2) &&
              (HASH_TYPE_MAX_NUM == prof[prof_type][prof_idx].hash_p2)){
        fprintf(fp,"  esp=%s-%s,%s-%s!\n", encryp[prof[prof_type][prof_idx].encryption_p2]
                  , hash[HASH_TYPE_SHA1]
                  , encryp[prof[prof_type][prof_idx].encryption_p2]
                  , hash[HASH_TYPE_SHA256]);
    }*/
    return;
}
void rc_ipsec_topology_set()
{
    int i,prof_count = 0;
    FILE *fp = NULL;
	const char *server_ike = "aes256-sha256-modp2048,aes256-sha256-modp3072,aes256-sha256-ecp256!";
	char *p_tmp = NULL, buf[SZ_MIN];
    p_tmp = &buf[0];

    memset(p_tmp, 0, sizeof(char) * SZ_MIN);
	fp = ipsec_config_open("/tmp/etc/ipsec.conf", 0);
	if (!fp) {
		logmessage("ipsec", "Cannot safely open ipsec.conf");
		return;
	}
	fprintf(fp,"conn %%default\n  keyexchange=ikev1\n  authby=secret\n  ike=%s\n", server_ike);

	for(prof_count = PROF_CLI; prof_count < PROF_ALL; prof_count++){
	    for(i = 0; i < MAX_PROF_NUM; i++){
			if(PROF_SVR == prof_count && i == 0 &&
			   !nvram_get_int("ipsec_server_ikev1_enable"))
				continue;
			if(IPSEC_CONN_EN_DOWN != prof[prof_count][i].ipsec_conn_en){
			if(PROF_SVR == prof_count)
	        	sprintf(&buf[0], "ipsec_profile_%d", i+1);
			else if(PROF_CLI == prof_count)
				sprintf(&buf[0], "ipsec_profile_client_%d", i+1);
				if(!ipsec_profile_valid(nvram_safe_get(buf), 0))
					continue;
			if(VPN_TYPE_NET_NET_SVR != prof[prof_count][i].vpn_type &&
			   VPN_TYPE_NET_NET_CLI != prof[prof_count][i].vpn_type &&
			   VPN_TYPE_NET_NET_PEER != prof[prof_count][i].vpn_type &&
			   VPN_TYPE_HOST_NET != prof[prof_count][i].vpn_type &&
			   VPN_TYPE_HOST_NET_CLI != prof[prof_count][i].vpn_type)
				continue;
	        fprintf(fp,"\nconn %s\n", prof[prof_count][i].profilename);
	        if(VPN_TYPE_HOST_NET != prof[prof_count][i].vpn_type){
            fprintf(fp,"##enforced UDP encapsulation (forceencaps=yes)\n"
                       "  keyingtries=%d\n  type=%s\n", prof[prof_count][i].keyingtries
                      , prof[prof_count][i].tun_type);
        	}
	        if(IKE_TYPE_AUTO == prof[prof_count][i].ike){
            	fprintf(fp,"  keyexchange=ikev1\n");
	        }
			else{
	            fprintf(fp,"  keyexchange=%s\n", ikev[prof[prof_count][i].ike]);
        	}

			if(IKE_TYPE_V2 == prof[prof_count][i].ike){
				//MOBIKE(RFC 4555) is for IKEv2 only.
				fprintf(fp,"  mobike=no\n");
			}

		    if(IKE_AGGRESSIVE_MODE == prof[prof_count][i].exchange){
            	fprintf(fp,"  aggressive=yes\n");
        	}

	        ipsec_conf_local_set(fp, i, prof_count);
	        ipsec_conf_remote_set(fp, i, prof_count);

			if(VPN_TYPE_HOST_NET != prof[prof_count][i].vpn_type
			 && VPN_TYPE_HOST_NET_CLI != prof[prof_count][i].vpn_type
			){
	            ipsec_conf_phase1_set(fp, i, prof_count);
	            ipsec_conf_phase2_set(fp, i, prof_count);
        	}
			else if(VPN_TYPE_HOST_NET == prof[prof_count][i].vpn_type) {
				fprintf(fp,"  ike=%s\n", server_ike);
				fprintf(fp,"  dpdtimeout=30s\n");
			}
			else	{
				fprintf(fp,"  ike=%s-%s-%s\n", encryp[ENCRYPTION_TYPE_AES256], hash[HASH_TYPE_SHA1], dh_group[DH_GROUP_2]);
				fprintf(fp,"  dpdtimeout=30s\n");	
			}
			if(DPD_CLEAR == prof[prof_count][i].dead_peer_detection)
				fprintf(fp,"  dpdaction=clear\n");
			else if(DPD_HOLD == prof[prof_count][i].dead_peer_detection)
				fprintf(fp,"  dpdaction=hold\n");
			else if(DPD_RESTART == prof[prof_count][i].dead_peer_detection)
				fprintf(fp,"  dpdaction=restart\n");
			
			if(DPD_NONE != prof[prof_count][i].dead_peer_detection)
				fprintf(fp,"  dpddelay=%ds\n", prof[prof_count][i].ipsec_dpd);
			
			if(VPN_TYPE_NET_NET_CLI == prof[prof_count][i].vpn_type
			 || VPN_TYPE_NET_NET_PEER == prof[prof_count][i].vpn_type
			 || VPN_TYPE_HOST_NET_CLI == prof[prof_count][i].vpn_type)
			{
				fprintf(fp,"  auto=start\n");
				/* re-initiate when the peer deletes the SA */
				if (_ipsec_prof_initiator(prof_count, i))
					fprintf(fp,"  closeaction=restart\n");
			}
			else
		        fprintf(fp,"  auto=add\n\n");
			/* "Disable": strongSwan's default is dpddelay=30s with no action,
			 * which still tears the IKE SA down on a missed liveness check
			 * without restarting it; 0 turns DPD off */
			if(DPD_NONE == prof[prof_count][i].dead_peer_detection)
				fprintf(fp,"  dpddelay=0s\n");
	    }
	}
	}

    if(NULL != fp){
        fclose(fp);
        run_postconf("ipsec","/etc/ipsec.conf");
    }
    return;
}
void rc_ipsec_nvram_convert_check(void)
{
	int i, prof_count = 0;
	char buf[SZ_MIN], buf_ext[SZ_MIN], tmpStr[SZ_MIN];
	char *nv=NULL, *nvp=NULL, *b=NULL;
	char *encryption_p1=NULL, *hash_p1=NULL, *dh_group=NULL;
	char *encryption_p2=NULL, *hash_p2=NULL, *pfs_group=NULL;
	
	for(prof_count = PROF_CLI; prof_count < PROF_ALL; prof_count++){
	    for(i = 1; i <= MAX_PROF_NUM; i++){
			if(PROF_SVR == prof_count){
				sprintf(&buf[0], "ipsec_profile_%d", i);
				sprintf(&buf_ext[0], "ipsec_profile_%d_ext", i);
			}
			else if(PROF_CLI == prof_count){
				sprintf(&buf[0], "ipsec_profile_client_%d", i);
				sprintf(&buf_ext[0], "ipsec_profile_client_%d_ext", i);
			}
			if(0 != strcmp(nvram_safe_get(&buf[0]), "")){
				if(0 == strcmp(nvram_safe_get(&buf_ext[0]),""))	/* if there no ext nvram, filled them. */
				{
				nvp = strdup(nvram_safe_get(&buf[0]));
				b = strsep(&nvp, ">");
				if(0 == strcmp(b, "4"))
					nvram_set(&buf_ext[0], "0>0>0>0>0>0");	/* none */
				else
					nvram_set(&buf_ext[0], "6>6>255>6>6>255");
				}
				else	/* if there is ext nvram but format not match, replace them. */
				{
					nv = nvp = strdup(nvram_safe_get(&buf_ext[0]));
					if (vstrsep(nv, ">", &encryption_p1, &hash_p1, &dh_group, &encryption_p2, &hash_p2, &pfs_group) == 6)
						continue;
					sprintf(tmpStr, "%s>%s>%s>%s>%s>255", encryption_p1, hash_p1, dh_group, encryption_p2, hash_p2);
					nvram_set(&buf_ext[0], tmpStr);
				}
			}

		}
	}
}
static int ipsec_prepare_config_dirs(void)
{
	if (!d_exists("/etc/ipsec.d") || !d_exists("/etc/strongswan.d")) {
		if (system("cp -rf /usr/etc/* /tmp/etc/") != 0 ||
		    !d_exists("/etc/ipsec.d") || !d_exists("/etc/strongswan.d")) {
			logmessage("ipsec", "Unable to prepare StrongSwan configuration defaults");
			return -1;
		}
	}
	return 0;
}

void rc_ipsec_config_init(void)
{
	int cur_bitmap_en[2] = {0, 0};
    memset((void *)&samba_prof, 0, sizeof(samba_prof));
    memset((void *)&prof[0][0], 0, sizeof(prof));
    //memset((void *)&ca_tab[0], 0, sizeof(ca_tab));
    memset((void *)&pre_samba_prof, 0, sizeof(pre_samba_prof));
	if (ipsec_prepare_config_dirs() < 0)
		return;
	if (ipsec_secure_dirs() < 0) {
		logmessage("ipsec", "Cannot secure IPsec directories; initialization stopped");
		return;
	}
    /*ipsec.conf init*/    
    rc_ipsec_conf_default_init();
    rc_ipsec_psk_xauth_rw_init();
	rc_ipsec_nvram_convert_check();
	pre_ipsec_prof_set();
	get_bitmap_scan(cur_bitmap_en);
	if(cur_bitmap_en[PROF_CLI] != 0)
		nvram_set_int("ipsec_client_enable", 1);
    /*ipsec.secrets init*/
    if(nvram_get_int("ipsec_server_enable") || nvram_get_int("ipsec_client_enable")
#ifdef RTCONFIG_INSTANT_GUARD
         || nvram_get_int("ipsec_ig_enable")
#endif
        )
		rc_ipsec_set(IPSEC_INIT,PROF_ALL);
    //rc_ipsec_secrets_set();
    //rc_ipsec_conf_set();
    /*ipsec pki shell script default generate*/
    //rc_ipsec_ca_default_gen();
    //rc_ipsec_pki_gen_exec();
    //rc_ipsec_ca_init();
    /*ca import*/
    //rc_ipsec_ca_import();
    return;
}
#if 0
static int cur_bitmap_en_scan()
{
    uint32_t cur_bitmap_en = 0, i = 0,prof_count = 0;
	for(prof_count = PROF_CLI; prof_count < PROF_ALL; prof_count++){
	    for(i = 0; i < MAX_PROF_NUM; i++){
			if(IPSEC_CONN_EN_UP == prof[prof_count][i].ipsec_conn_en){
	        	cur_bitmap_en |= (uint32_t)(1 << i);
	        }
	    }
	}
    return cur_bitmap_en;
}
#endif

void get_bitmap_scan(int *cur_bitmap_en)
{
	uint32_t i = 0,prof_count = 0;
	for(prof_count = PROF_CLI; prof_count < PROF_ALL; prof_count++){
	    for(i = 0; i < MAX_PROF_NUM; i++){
			if(IPSEC_CONN_EN_UP == prof[prof_count][i].ipsec_conn_en){
	        	cur_bitmap_en[prof_count] |= (uint32_t)(1 << i);
	        }
	    }
	}
	return;
}

int rc_ipsec_client_profile_enabled(void)
{
	char key[32], profile[SZ_BUF], *next, *field;
	int unit, field_index;

	for (unit = 1; unit <= MAX_PROF_NUM; unit++) {
		snprintf(key, sizeof(key), "ipsec_profile_client_%d", unit);
		if (!ipsec_profile_valid(nvram_safe_get(key), 0))
			continue;
		strlcpy(profile, nvram_safe_get(key), sizeof(profile));
		next = profile;
		for (field_index = 0; field_index < 37; field_index++) {
			if (strsep(&next, ">") == NULL)
				break;
		}
		if (field_index != 37)
			continue;
		field = strsep(&next, ">");
		if (field && atoi(field) == IPSEC_CONN_EN_UP)
			return 1;
	}
	return 0;
}

void run_ipsec_firewall_scripts(void)
{
	ipsec_run_script(FILE_PATH_IPSEC_IPTABLES_RULE);
	return;
}

static int
ipsec_ipv4_prefix_valid(const char *value)
{
	char address[32] = {0};
	char *prefix;
	struct in_addr parsed_address;
	unsigned int prefix_length = 0;
	const unsigned char *character;

	if(!value || !*value || strlen(value) >= sizeof(address))
		return 0;
	strlcpy(address, value, sizeof(address));
	prefix = strchr(address, '/');
	if(prefix){
		*prefix++ = '\0';
		if(!*prefix)
			return 0;
		for(character = (const unsigned char *)prefix; *character; character++){
			if(*character < '0' || *character > '9')
				return 0;
			prefix_length = prefix_length * 10 + (*character - '0');
			if(prefix_length > 32)
				return 0;
		}
	}
	return inet_pton(AF_INET, address, &parsed_address) == 1;
}

static int
ipsec_ipv4_prefix_list_valid(const char *value)
{
	char subnets[SZ_128BUF] = {0};
	char *subnet, *next;

	if(!value || !*value || strlen(value) >= sizeof(subnets))
		return 0;
	strlcpy(subnets, value, sizeof(subnets));
	next = subnets;
	while((subnet = strsep(&next, ",")) != NULL){
		if(!ipsec_ipv4_prefix_valid(subnet))
			return 0;
	}
	return 1;
}

#if defined(RTCONFIG_QUICKSEC)
static qs_virtual_ip_t 
get_virtual_ip_format(char *virtual_subnet)
{
	char *ip, *mask;
	int i=0;
	int ip_1, ip_2, ip_3, ip_4;
	int mask_1, mask_2, mask_3, mask_4, mask_tmp;
	int ip_start_1, ip_start_2, ip_start_3, ip_start_4;
	int ip_end_1, ip_end_2, ip_end_3, ip_end_4;
	
	qs_virtual_ip_t virtual_ip;
	memset(&virtual_ip, 0, sizeof(qs_virtual_ip_t));

	ip = strtok(virtual_subnet, "/");
	mask = strtok(NULL, "/");
	//DBG(("ip=%s,mask=%s\n", ip, mask));
	
	ip_1 = atoi(strtok(ip, "."));
	ip_2 = atoi(strtok(NULL, "."));
	ip_3 = atoi(strtok(NULL, "."));
	ip_4 = atoi(strtok(NULL, "."));
	
	mask_tmp = atoi(mask);
	int bitpatten = 0xff00;
	
	if( mask_tmp >= 8){
		mask_1 = 255;
		mask_tmp -= 8;
	}
	else{
		i = mask_1;
		while (i > 0){
			bitpatten = bitpatten >> 1;
			i--;
		}
		mask_1 = bitpatten & 0xff;	
	}
	
	if( mask_tmp >= 8){
		mask_2 = 255;
		mask_tmp -= 8;
	}
	else{
		i = mask_2;
		while (i > 0){
			bitpatten = bitpatten >> 1;
			i--;
		}
		mask_2 = bitpatten & 0xff;	
	}
	
	if( mask_tmp >= 8){
		mask_3 = 255;
		mask_tmp -= 8;
	}
	else{
		i = mask_3;
		int bitpatten = 0xff00; 
		while (i > 0){
			bitpatten = bitpatten >> 1;
			i--;
		}
		
		mask_3 = bitpatten & 0xff;	
	}
	//DBG(("mask_tmp=%d\n",mask_tmp));
	if( mask_tmp >= 8){
		mask_4 = 255;
	}
	else{
		i = mask_tmp;
		while (i > 0){
			bitpatten = bitpatten >> 1;
			i--;
		}
		mask_4 = bitpatten & 0xff;	
	}
	
	//DBG(("%d %d %d %d\n", mask_1, mask_2, mask_3, mask_4));
	//DBG(("%d %d %d %d\n", ip_1, ip_2, ip_3, ip_4));
	
	ip_start_1 = ip_1 & mask_1;
	ip_start_2 = ip_2 & mask_2;
	ip_start_3 = ip_3 & mask_3;
	ip_start_4 = (ip_4 & mask_4) + 1;
	
	ip_end_1 = ip_1 | (~ mask_1 & 0xff);
	ip_end_2 = ip_2 | (~ mask_2 & 0xff);
	ip_end_3 = ip_3 | (~ mask_3 & 0xff);
	ip_end_4 = (ip_4 | (~ mask_4 & 0xff)) - 1;
	
	sprintf(virtual_ip.ip_start, "%d.%d.%d.%d", ip_start_1, ip_start_2, ip_start_3, ip_start_4);
	sprintf(virtual_ip.ip_end, "%d.%d.%d.%d", ip_end_1, ip_end_2, ip_end_3, ip_end_4);
	sprintf(virtual_ip.subnet, "%d.%d.%d.%d", mask_1, mask_2, mask_3, mask_4);
	//DBG(("start_IP=%s, end_IP=%s, subnet=%s\n", ip_start, ip_end, subnet_mask));

	return virtual_ip;
}

void rc_ipsec_topology_set_XML()
{
	int i,prof_count = 0;
    FILE *fp = NULL;
    char *p_tmp = NULL, buf[SZ_MIN];
    p_tmp = &buf[0];
	char flag_buf[SZ_64BUF], alg_buf[SZ_64BUF];
    char *s_tmp = NULL, buf1[SZ_BUF];
	char alg_enc[SZ_MIN], alg_hash[SZ_MIN];
    s_tmp = &buf1[0];
	qs_virtual_ip_t virtual_ip;
	char lan_class[32];
	char *subnet, *subnet_total;

    memset(p_tmp, 0, sizeof(char) * SZ_MIN);
	memset(&virtual_ip, 0, sizeof(qs_virtual_ip_t));
	memset(alg_buf, 0, sizeof(char)* SZ_64BUF);
	   
	if((fp = fopen("/tmp/quicksecpm.xml", "w")) == NULL){
		DBG(("OPEN %s FAIL!!\n", "/tmp/quicksecpm.xml"));
		return;
	}
	fprintf(fp,"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n");
	fprintf(fp,"<!DOCTYPE quicksec PUBLIC \"quicksec:dtd\" \"quicksec.dtd\">\n");
	fprintf(fp,"<quicksec>\n");
	fprintf(fp,"  <params>\n");
	
	for(prof_count = PROF_CLI; prof_count < PROF_ALL; prof_count++){
	    for(i = 0; i < MAX_PROF_NUM; i++){
			if(IPSEC_CONN_EN_DOWN != prof[prof_count][i].ipsec_conn_en){
				if(PROF_SVR == prof_count)
		        	sprintf(&buf[0], "ipsec_profile_%d", i+1);
				else if(PROF_CLI == prof_count)
					sprintf(&buf[0], "ipsec_profile_client_%d", i+1);
		        memset(s_tmp, '\0', SZ_BUF);
				if(!ipsec_profile_valid(nvram_safe_get(buf), 0))
				    continue;
				strlcpy(s_tmp, nvram_safe_get(buf), sizeof(buf1));
		        if('\0' == *s_tmp){
		            memset((ipsec_prof_t *)&prof[prof_count][i], 0, sizeof(ipsec_prof_t));
		            prof[prof_count][i].ipsec_conn_en = IPSEC_CONN_EN_DEFAULT;
		            continue;
		        }
				
				if(VPN_TYPE_HOST_NET == prof[prof_count][i].vpn_type)
				{
					/* virtual server settings */
					fprintf(fp,"    <address-pool");
					if(0 != strlen(samba_prof.dns1) && 0 != strlen(samba_prof.dns2))
						fprintf(fp," dns=\"%s;%s\"", samba_prof.dns1, samba_prof.dns2);
					else if(0 != strlen(samba_prof.dns1))
						fprintf(fp," dns=\"%s\"", samba_prof.dns1);
					else if(0 != strlen(samba_prof.dns2))
						fprintf(fp," dns=\"%s\"", samba_prof.dns2);
						
					if(0 != strlen(samba_prof.nbios1) && 0 != strlen(samba_prof.nbios2))
						fprintf(fp," wins=\"%s;%s\"", samba_prof.nbios1, samba_prof.nbios2);
					else if(0 != strlen(samba_prof.nbios1))
						fprintf(fp," wins=\"%s\"", samba_prof.nbios1);
					else if(0 != strlen(samba_prof.nbios2))
						fprintf(fp," wins=\"%s\"", samba_prof.nbios2);
					fprintf(fp,">\n");
					ip2class(nvram_safe_get("lan_ipaddr"), nvram_safe_get("lan_netmask"), lan_class);
					if(0 != strcmp(prof[prof_count][i].local_subnet,lan_class))
						strncpy(prof[prof_count][i].local_subnet, lan_class, 32);
					fprintf(fp,"      <subnet>%s</subnet>\n", prof[prof_count][i].local_subnet);
					strlcpy(buf, prof[prof_count][i].virtual_subnet, sizeof(buf));
					virtual_ip = get_virtual_ip_format(buf);
					//DBG(("virtual_subnet=%s\n",prof[prof_count][i].virtual_subnet));
					fprintf(fp,"      <address netmask=\"%s\">%s-%s</address>\n", virtual_ip.subnet, virtual_ip.ip_start,virtual_ip.ip_end);					
					fprintf(fp,"    </address-pool>\n");
				}			
			}
		}
	}

	fprintf(fp,"    <auth-domain>\n");
	for(prof_count = PROF_CLI; prof_count < PROF_ALL; prof_count++){
		for(i = 0; i < MAX_PROF_NUM; i++){
			if(IPSEC_CONN_EN_DOWN != prof[prof_count][i].ipsec_conn_en){
				if(VPN_TYPE_HOST_NET == prof[prof_count][i].vpn_type)
					fprintf(fp,"      <remote-secret id-type=\"email\" id=\"hostcli@ipsec.com\">%s</remote-secret>\n", prof[prof_count][i].auth_method_key);
				else
					fprintf(fp,"      <remote-secret id-type=\"email\" id=\"%s\">%s</remote-secret>\n", prof[prof_count][i].remote_id, prof[prof_count][i].auth_method_key);

				/* support xauth server */
				if(IPSEC_AUTH2_TYP_SVR == prof[prof_count][i].xauth){
					char ipsec_client_list_name[SZ_MIN], xauth_buf[SZ_MAX], xauth_tmp[SZ_MAX];
					char *p_str = NULL, *p_str1 = NULL;
					char *delim = "\n";
					char *pch;
					int idx = 0;
					memset(ipsec_client_list_name, 0, sizeof(char) * SZ_MIN);
					sprintf(ipsec_client_list_name, "ipsec_client_list_%d", i+1);

					/* xauth account/password */
					if(NULL != nvram_safe_get(ipsec_client_list_name)){
						p_str = &xauth_buf[0];
						p_str1 = &xauth_tmp[0];
						memset(xauth_buf, 0, sizeof(char) * SZ_MAX);
						memset(xauth_tmp, 0, sizeof(char) * SZ_MAX);
						if(strlcpy(xauth_buf, nvram_safe_get(ipsec_client_list_name), sizeof(xauth_buf)) >= sizeof(xauth_buf))
							continue;
						while('\0' != *p_str){
							if('<' == *p_str){
								*p_str = '\n';
							}
							if('>' == *p_str){
								*p_str = '\n';
							}
							*p_str1++ = *p_str++;
						}
						*p_str1 = '\0';
						pch = strtok(xauth_tmp,delim);
						while (pch != NULL)
						{
							if(idx % 2 == 0)
								fprintf(fp,"        <password user-name=\"%s",pch);
							else
								fprintf(fp,"\" password=\"%s\"/>\n",pch);
							pch = strtok (NULL, delim);

							idx++;
						}  
					}
				}
			}
		}
	}
	fprintf(fp,"    </auth-domain>\n");	
	fprintf(fp,"  </params>\n");
	fprintf(fp,"  <policy>\n");
	
	for(prof_count = PROF_CLI; prof_count < PROF_ALL; prof_count++){
		for(i = 0; i < MAX_PROF_NUM; i++){
			if(IPSEC_CONN_EN_DOWN != prof[prof_count][i].ipsec_conn_en){
				fprintf(fp,"  <!-- %s config -->\n", prof[prof_count][i].profilename);	
				fprintf(fp,"    <tunnel name=\"%s\"", prof[prof_count][i].profilename);

				flag_buf[0] = '\0';
				if(VPN_TYPE_NET_NET_SVR == prof[prof_count][i].vpn_type || VPN_TYPE_HOST_NET == prof[prof_count][i].vpn_type)
					strcat_r(flag_buf," dont-initiate",flag_buf);
				if(VPN_TYPE_NET_NET_PEER == prof[prof_count][i].vpn_type || VPN_TYPE_NET_NET_CLI == prof[prof_count][i].vpn_type)
					strcat_r(flag_buf," auto",flag_buf);	
				if(IPSEC_AUTH2_TYP_SVR == prof[prof_count][i].xauth)
					strcat_r(flag_buf," xauth-methods",flag_buf);
				if(VPN_TYPE_HOST_NET == prof[prof_count][i].vpn_type)
					strcat_r(flag_buf," require-cfgmode allow-cfgmode",flag_buf);
				if(IKE_AGGRESSIVE_MODE == prof[prof_count][i].exchange)
					strcat_r(flag_buf," aggressive-mode",flag_buf);
				if(0 == strcmp(prof[prof_count][i].tun_type,"transport"))
					strcat_r(flag_buf," transport",flag_buf);
				
				if(0 != strlen(flag_buf))
					fprintf(fp," flags=\"%s\"", flag_buf + 1);

				flag_buf[0] = '\0';
				DBG(("enc2=%d, hash2=%d\n",prof[prof_count][i].encryption_p2, prof[prof_count][i].hash_p2));

				if(ENCRYPTION_TYPE_AES128 == prof[prof_count][i].encryption_p2)
					strcat_r(flag_buf,"aes",flag_buf);
				else if(ENCRYPTION_TYPE_3DES == prof[prof_count][i].encryption_p2)
					strcat_r(flag_buf,"3des",flag_buf);	

				if(HASH_TYPE_SHA1 == prof[prof_count][i].hash_p2)
					strcat_r(flag_buf," sha1",flag_buf);
				else if(HASH_TYPE_SHA256 == prof[prof_count][i].hash_p2)
					strcat_r(flag_buf," sha2",flag_buf);
				DBG(("flag_buf=%s\n", flag_buf));
				if(0 != strlen(flag_buf))
					fprintf(fp," transform=\"esp %s\"", flag_buf);	
				if(0 != prof[prof_count][i].keylife_p1)
					fprintf(fp," ike-life=\"%d\"", prof[prof_count][i].keylife_p1);	
				fprintf(fp,">\n");	
				if(VPN_TYPE_HOST_NET == prof[prof_count][i].vpn_type)
					fprintf(fp,"      <identity id-type=\"email\" id=\"hostsrv@ipsec.com\">\n");
				else
					fprintf(fp,"      <identity id-type=\"email\" id=\"%s\">\n", prof[prof_count][i].local_id);
				fprintf(fp,"        <local-secret>%s</local-secret>\n", prof[prof_count][i].auth_method_key);
				fprintf(fp,"      </identity>\n");
				if(VPN_TYPE_HOST_NET == prof[prof_count][i].vpn_type)
					fprintf(fp,"      <identity type=\"remote\" id-type=\"email\" id=\"hostcli@ipsec.com\"/>\n");
				else
					fprintf(fp,"      <identity type=\"remote\" id-type=\"email\" id=\"%s\" flags=\"enforce-identity\"/>\n", prof[prof_count][i].remote_id);

				DBG(("enc=%d, hash=%d\n",prof[prof_count][i].encryption_p1, prof[prof_count][i].hash_p1));
				flag_buf[0] = '\0';
				
				if(ENCRYPTION_TYPE_AES128 == prof[prof_count][i].encryption_p1)
					strcat_r(flag_buf,"aes",flag_buf);
				else if(ENCRYPTION_TYPE_3DES == prof[prof_count][i].encryption_p1)
					strcat_r(flag_buf,"3des",flag_buf);					
				
				
				if(HASH_TYPE_SHA1 == prof[prof_count][i].hash_p1)
					strcat_r(flag_buf," sha1",flag_buf);
				else if(HASH_TYPE_SHA256 == prof[prof_count][i].hash_p1)
					strcat_r(flag_buf," sha2",flag_buf);
				if(0 != strlen(flag_buf))
					fprintf(fp,"      <ike-algorithms>%s</ike-algorithms>\n", flag_buf);
				
				if(ENCRYPTION_TYPE_AES128 == prof[prof_count][i].encryption_p1)
					fprintf(fp,"      <algorithm-properties algorithm=\"aes\" min-key-size=\"128\" max-key-size=\"128\" default-key-size=\"128\"/>\n");
				if(HASH_TYPE_SHA256 == prof[prof_count][i].hash_p1)
					fprintf(fp,"      <algorithm-properties algorithm=\"sha2\" min-key-size=\"256\" max-key-size=\"256\" default-key-size=\"256\"/>\n");
				
				if(0 != prof[prof_count][i].keylife_p2)
					fprintf(fp,"      <life type=\"seconds\">%d</life>\n", prof[prof_count][i].keylife_p2);	
				if(0 != strcmp(prof[prof_count][i].remote_gateway, "null"))
					fprintf(fp,"        <peer>%s</peer>\n", prof[prof_count][i].remote_gateway);
				fprintf(fp,"      <local-ip>%s</local-ip>\n", prof[prof_count][i].local_pub_ip);
				fprintf(fp,"      <ike-versions>%d</ike-versions>\n", prof[prof_count][i].ike);
				if(0 != prof[prof_count][i].dead_peer_detection)
					fprintf(fp,"      <dpd-timeout>%d</dpd-timeout>\n", prof[prof_count][i].ipsec_dpd);
				fprintf(fp,"    </tunnel>\n");
				if(VPN_TYPE_HOST_NET != prof[prof_count][i].vpn_type){
					fprintf(fp,"    <rule to-tunnel=\"%s\">\n", prof[prof_count][i].profilename);
					//fprintf(fp,"      <src>ipv4(%s)</src>\n",prof[prof_count][i].local_subnet);
					//fprintf(fp,"      <dst>ipv4(%s)</dst>\n",prof[prof_count][i].remote_subnet);
					fprintf(fp,"      <src>");
					subnet_total = strdup(prof[prof_count][i].local_subnet);
					while((subnet = strsep(&subnet_total, ",")) != NULL){
						if(NULL != strstr(subnet, ":"))
							fprintf(fp,"ipv6(%s),", subnet);
						else
							fprintf(fp,"ipv4(%s),", subnet);
				    }
					fprintf(fp,"</src>\n");
					fprintf(fp,"      <dst>");
					subnet_total = strdup(prof[prof_count][i].remote_subnet);
					while((subnet = strsep(&subnet_total, ",")) != NULL){
						if(NULL != strstr(subnet, ":"))
							fprintf(fp,"ipv6(%s),", subnet);
						else
							fprintf(fp,"ipv4(%s),", subnet);
				    }
					fprintf(fp,"</dst>\n");
					fprintf(fp,"    </rule>\n");
				}

				if(VPN_TYPE_HOST_NET == prof[prof_count][i].vpn_type){
					fprintf(fp,"    <rule from-tunnel=\"%s\"/>\n", prof[prof_count][i].profilename);
				}
				else{
					fprintf(fp,"    <rule from-tunnel=\"%s\">\n", prof[prof_count][i].profilename);
					//fprintf(fp,"      <src>ipv4(%s)</src>\n", prof[prof_count][i].remote_subnet);
					//fprintf(fp,"      <dst>ipv4(%s)</dst>\n", prof[prof_count][i].local_subnet);
					fprintf(fp,"      <src>");
					subnet_total = strdup(prof[prof_count][i].remote_subnet);
					while((subnet = strsep(&subnet_total, ",")) != NULL){
						if(NULL != strstr(subnet, ":"))
							fprintf(fp,"ipv6(%s),", subnet);
						else
							fprintf(fp,"ipv4(%s),", subnet);
				    }
					fprintf(fp,"</src>\n");
					fprintf(fp,"      <dst>");
					subnet_total = strdup(prof[prof_count][i].local_subnet);
					while((subnet = strsep(&subnet_total, ",")) != NULL){
						if(NULL != strstr(subnet, ":"))
							fprintf(fp,"ipv6(%s),", subnet);
						else
							fprintf(fp,"ipv4(%s),", subnet);
				    }
					fprintf(fp,"</dst>\n");
					fprintf(fp,"    </rule>\n");
				}
			}
		}
	}
		
	fprintf(fp,"    <rule>\n");
	fprintf(fp,"      <src>ipv4(0.0.0.0/0)</src>\n");
	fprintf(fp,"      <dst>ipv4(0.0.0.0/0)</dst>\n");	
	fprintf(fp,"    </rule>\n");
	fprintf(fp,"  </policy>\n");
	fprintf(fp,"</quicksec>\n");
	fclose(fp);
    return;
}

#endif

#ifdef RTCONFIG_UPNPC_NEW
int upnpclist_content_parser(char *str, upnpc_list_t *ucl)
{
	int n;
	int complete = 0;
	char *nextptr = NULL;
	char *token = NULL;
	char processbuf[256] = {0};

	if(!str || !ucl)
	{
		_dprintf("[upnpclist_content_parser]Null pointers!\n");
		return -1;
	}

	snprintf(processbuf, sizeof(processbuf), "%s", str);

	token = strtok(processbuf, "'");
	if(token)
	{
		memset(ucl, 0, sizeof(*ucl));
		n = 0;
		//token="1 UDP 25261->192.168.1.230:25261 'libtorrent/1.0.5.0 at 192.168.1.230:25261' '' 0"
		n = sscanf(token, "%d %s %[^->]->%[^:]:%s", &(ucl->index), ucl->protocol, ucl->extPort, ucl->intClient, ucl->intPort);

		if(n == 5)
		{
			nextptr = processbuf + strlen(token) + 1;
			token = strstr(nextptr, "'");
			if(token)
			{
				*token = '\0';
				snprintf(ucl->desc, sizeof(ucl->desc), "%s", nextptr);
				nextptr = strstr(token + 1, "'");
				if(nextptr)
				{
					nextptr++;
					token = strstr(nextptr, "'");
					if(token)
					{
						*token = '\0';
						snprintf(ucl->rHost, sizeof(ucl->rHost), "%s", nextptr);
						n = sscanf(token + 1, "%s", ucl->duration);
						if(n == 1)
						{
							complete = 1;
						}
					}
				}
			}
		}
	}

	if(complete == 1)
	{
		if(nvram_get_int("ipsec_upnpc_debug") == 1)
		{
			_dprintf("index=%d\n", ucl->index);
			_dprintf("protocol=%s\n", ucl->protocol);
			_dprintf("extPort=%s\n", ucl->extPort);
			_dprintf("intClient=%s\n", ucl->intClient);
			_dprintf("intPort=%s\n", ucl->intPort);
			_dprintf("desc=%s\n", ucl->desc);
			_dprintf("rHost=%s\n", ucl->rHost);
			_dprintf("duration=%s\n", ucl->duration);
		}
	}

	return (complete == 1);
}

int scan_upnpclist(char *filename, upnpc_list_t target, char *output_duration, int len)
{
	FILE *fp = NULL;
	char linebuf[256] = {0};
	char processbuf[256] = {0};
	upnpc_list_t ucl;
	int ret;
	int match = 0;

	if(!filename)
	{
		_dprintf("[%s]Null pointer.\n", __FUNCTION__);
		return 0;
	}

	fp = fopen(filename, "r");
	if(fp)
	{
		if(fgets(linebuf, sizeof(linebuf), fp))
		{
			snprintf(processbuf, sizeof(processbuf), "%s", trimNL(trimWS(linebuf)));
			if(strcmp(processbuf, "i protocol exPort->inAddr:inPort description remoteHost leaseTime") == 0)
			{
				while(fgets(linebuf, sizeof(linebuf), fp))
				{
					ret = upnpclist_content_parser(trimNL(trimWS(linebuf)), &ucl);
					if(ret == 1)
					{
						if((strcmp(ucl.protocol, target.protocol) == 0) && (strcmp(ucl.intClient, target.intClient) == 0))
						{
							if((strcmp(ucl.extPort, target.extPort) == 0) && (strcmp(ucl.intPort, target.intPort) == 0))
							{
								match = 1;
								if((output_duration) && (len > 0))
								{
									snprintf(output_duration, len, "%s", ucl.duration);
								}
								break;
							}
						}
					}
				}
			}
			else
			{
				_dprintf("[%s]Wrong format.\n", __FUNCTION__);
			}
		}
		else
		{
			_dprintf("[%s]Empty file.\n", __FUNCTION__);
		}
		fclose(fp);
	}
	else
	{
		_dprintf("[%s]Cannot open file [%s].\n", __FUNCTION__, filename);
	}

	return (match == 1);
}

void add_upnp_port(int type)
{
	char cmd[256] = {0};
	char protocol[4] = "UDP";
	char duration[16] = "86400"; //You can set it "86400000" if you want.
	char prefix[16] = {0};
	char wan_ifname[16] = {0};
	char wan_ipaddr[32] = {0};
	int r = 0;
	upnpc_list_t target;

	nvram_set_int("ipsec_upnpc_ext_isakmp_port", 0);
	nvram_set_int("ipsec_upnpc_ext_esp_port", 0);
	memset(&target, 0, sizeof(target));

	if((strcmp(nvram_safe_get("ipsec_upnpc_duration"), "") != 0) && (nvram_get_int("ipsec_upnpc_duration") != 0))
	{
		snprintf(duration, sizeof(duration), "%s", nvram_safe_get("ipsec_upnpc_duration"));
	}

	if((type != UPNPC_TYPE_UDP) && (type != UPNPC_TYPE_TCP))
	{
		_dprintf("[%s]Wrong type:[%d]\n", __FUNCTION__, type);
		logmessage("rc_ipsec", "[%s]Wrong type:[%d]\n", __FUNCTION__, type);
		return;
	}

	if(type == UPNPC_TYPE_TCP)
	{
		snprintf(protocol, sizeof(protocol), "%s", "TCP");
	}
	snprintf(prefix, sizeof(prefix), "wan%d_", get_active_wan_unit());
	snprintf(wan_ifname, sizeof(wan_ifname), "%s", nvram_pf_safe_get(prefix, "ifname"));
	snprintf(wan_ipaddr, sizeof(wan_ipaddr), "%s", nvram_pf_safe_get(prefix, "ipaddr"));

	snprintf(target.protocol, sizeof(target.protocol), "%s", protocol);
	snprintf(target.intClient, sizeof(target.intClient), "%s", wan_ipaddr);
	snprintf(target.extPort, sizeof(target.extPort), "%d", nvram_get_int("ipsec_isakmp_ext_port"));
	snprintf(target.intPort, sizeof(target.intPort), "%d", nvram_get_int("ipsec_isakmp_port"));

	snprintf(cmd, sizeof(cmd), "miniupnpc-new -m %s -i -a %s %d %d %s %s", wan_ifname, wan_ipaddr, nvram_get_int("ipsec_isakmp_port"), nvram_get_int("ipsec_isakmp_ext_port"), protocol, duration);
	system(cmd);
	snprintf(cmd, sizeof(cmd), "miniupnpc-new -m %s -i -a %s %d %d %s %s", wan_ifname, wan_ipaddr, nvram_get_int("ipsec_nat_t_port"), nvram_get_int("ipsec_nat_t_ext_port"), protocol, duration);
	system(cmd);

	snprintf(cmd, sizeof(cmd), "miniupnpc-new -m eth0 -i -f %s", UPNPC_OUTPUT_FILE);
	system(cmd);

	r = scan_upnpclist(UPNPC_OUTPUT_FILE, target, NULL, 0);
	if(r == 1)
	{
		nvram_set_int("ipsec_upnpc_ext_isakmp_port", nvram_get_int("ipsec_isakmp_ext_port"));
	}
	_dprintf("[%s]Create ISAKMP port [%d] is %s\n", __FUNCTION__, nvram_get_int("ipsec_isakmp_ext_port"), (r == 1)?"successful":"failed");
	logmessage("rc_ipsec", "[%s]Create ISAKMP port [%d] is %s\n", __FUNCTION__, nvram_get_int("ipsec_isakmp_ext_port"), (r == 1)?"successful":"failed");

	r = 0;
	snprintf(target.extPort, sizeof(target.extPort), "%d", nvram_get_int("ipsec_nat_t_ext_port"));
	snprintf(target.intPort, sizeof(target.intPort), "%d", nvram_get_int("ipsec_nat_t_port"));
	r = scan_upnpclist(UPNPC_OUTPUT_FILE, target, NULL, 0);
	if(r == 1)
	{
		nvram_set_int("ipsec_upnpc_ext_esp_port", nvram_get_int("ipsec_nat_t_ext_port"));
	}
	_dprintf("[%s]Create ESP port [%d] is %s\n", __FUNCTION__, nvram_get_int("ipsec_nat_t_ext_port"), (r == 1)?"successful":"failed");
	logmessage("rc_ipsec", "[%s]Create ESP port [%d] is %s\n", __FUNCTION__, nvram_get_int("ipsec_nat_t_ext_port"), (r == 1)?"successful":"failed");

}
#endif /* RTCONFIG_UPNPC_NEW */

static void rc_strongswan_plugin_set()
{
	FILE *fp;
	char path[128] = {0};
	strlcpy(path, "/etc/strongswan.d/charon/updown.conf", sizeof(path));
	fp = fopen(path, "w");
	if (fp) {
		fputs("updown {\n"
				"	dns_handler = yes\n"
				"	load = yes\n"
				"}\n", fp);
		fclose(fp);
	}
	strlcpy(path, "/etc/strongswan.d/charon/resolve.conf", sizeof(path));
	fp = fopen(path, "w");
	if (fp) {
		fputs("resolve {\n"
				"	load = no\n"
				"}\n", fp);
		fclose(fp);
	}
}

#ifdef RTCONFIG_OPENVPN
static int _ipsec_director_rules_update(int unit);
#endif

/* "a.b.c.d/len" (host bits allowed, as profiles store e.g. 192.168.1.1/24)
 * -> "network/len"; *len_out gets the prefix length. */
static int _ipsec_killswitch_prefix(const char *in, char *out, size_t size, int *len_out)
{
	char host[INET_ADDRSTRLEN], net[INET_ADDRSTRLEN], tail;
	struct in_addr address;
	int len;

	if (sscanf(in, "%15[0-9.]/%d%c", host, &len, &tail) != 2 || len < 0 || len > 32 ||
	    inet_pton(AF_INET, host, &address) != 1)
		return 0;
	address.s_addr &= len ? htonl(0xffffffffU << (32 - len)) : 0;
	if (!inet_ntop(AF_INET, &address, net, sizeof(net)))
		return 0;
	snprintf(out, size, "%s/%d", net, len);
	*len_out = len;
	return 1;
}

/*
 * Killswitch of client profile <unit> (1-based): enabled in nvram, a
 * net-to-net client that is set to connect, in "Redirect all" mode. With
 * VPN Director, clients that are not routed through the tunnel use the WAN
 * legitimately, so no killswitch applies. Copies the profile's local and
 * remote subnet lists (comma separated). prof[] is parsed into and restored,
 * so callers outside the IPsec code (the firewall) see no side effect.
 */
static int _ipsec_killswitch_profile(int unit, char *local, size_t local_size,
		char *remote, size_t remote_size)
{
	char name[40], buf[SZ_BUF];
	struct ipsec_prof_s saved;
	int active;

	snprintf(name, sizeof(name), "ipsec_client%d_killswitch", unit);
	if (!nvram_match(name, "1"))
		return 0;
	snprintf(name, sizeof(name), "ipsec_client%d_routing_mode", unit);
	if (nvram_match(name, "director"))
		return 0;
	snprintf(name, sizeof(name), "ipsec_profile_client_%d", unit);
	strlcpy(buf, nvram_safe_get(name), sizeof(buf));
	if (!*buf)
		return 0;

	memcpy(&saved, &prof[PROF_CLI][unit - 1], sizeof(saved));
	ipsec_prof_fill(unit - 1, buf, PROF_CLI);
	active = prof[PROF_CLI][unit - 1].vpn_type == VPN_TYPE_NET_NET_CLI &&
		 prof[PROF_CLI][unit - 1].ipsec_conn_en == IPSEC_CONN_EN_UP;
	strlcpy(local, prof[PROF_CLI][unit - 1].local_subnet, local_size);
	strlcpy(remote, prof[PROF_CLI][unit - 1].remote_subnet, remote_size);
	memcpy(&prof[PROF_CLI][unit - 1], &saved, sizeof(saved));
	return active;
}

/*
 * An enabled net-to-net client profile that tunnels everything (remote
 * 0.0.0.0/0, not VPN Director mode): while it is up the router's own traffic
 * uses the tunnel too, and moves between the WAN and the tunnel with it.
 * prof[] is parsed into and restored, as above.
 */
int ipsec_full_tunnel_enabled(void)
{
	char name[40], buf[SZ_BUF], remote[SZ_128BUF], *next, *r;
	struct ipsec_prof_s saved;
	int unit, active;

	for (unit = 1; unit <= MAX_PROF_NUM; unit++) {
		snprintf(name, sizeof(name), "ipsec_client%d_routing_mode", unit);
		if (nvram_match(name, "director"))
			continue;
		snprintf(name, sizeof(name), "ipsec_profile_client_%d", unit);
		strlcpy(buf, nvram_safe_get(name), sizeof(buf));
		if (!ipsec_profile_valid(buf, 0))
			continue;
		memcpy(&saved, &prof[PROF_CLI][unit - 1], sizeof(saved));
		ipsec_prof_fill(unit - 1, buf, PROF_CLI);
		active = prof[PROF_CLI][unit - 1].vpn_type == VPN_TYPE_NET_NET_CLI &&
			 prof[PROF_CLI][unit - 1].ipsec_conn_en == IPSEC_CONN_EN_UP;
		strlcpy(remote, prof[PROF_CLI][unit - 1].remote_subnet, sizeof(remote));
		memcpy(&prof[PROF_CLI][unit - 1], &saved, sizeof(saved));
		if (!active)
			continue;
		next = remote;
		while ((r = strsep(&next, ",")) != NULL)
			if (!strcmp(r, "0.0.0.0/0"))
				return 1;
	}
	return 0;
}

static int _ipsec_killswitch_ifname_valid(const char *ifname)
{
	size_t len = strlen(ifname);

	return len > 0 && len < IFNAMSIZ &&
	       strspn(ifname, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == len;
}

/* Active killswitches as "unit|local|remote;..." */
#define IPSEC_KILLSWITCH_STATE	"/tmp/.ipsec_killswitch"
#define IPSEC_KILLSWITCH_SIG_SZ	(MAX_PROF_NUM * (2 * SZ_128BUF + 8))

static void _ipsec_killswitch_signature(char *sig, size_t size)
{
	char local[SZ_128BUF], remote[SZ_128BUF], item[2 * SZ_128BUF + 8];
	int unit;

	sig[0] = '\0';
	for (unit = 1; unit <= MAX_PROF_NUM; unit++) {
		if (!_ipsec_killswitch_profile(unit, local, sizeof(local), remote, sizeof(remote)))
			continue;
		snprintf(item, sizeof(item), "%d|%s|%s;", unit, local, remote);
		strlcat(sig, item, size);
	}
}

/*
 * Filter-table rules (iptables-restore syntax) for every active killswitch.
 * The firewall writes them before its ESTABLISHED accept, so they are in
 * place before a tunnel first comes up and also stop running flows when it
 * goes down. Traffic from a profile's local subnet to its remote subnet that
 * would leave a WAN interface unencrypted (no IPsec policy matched) is
 * rejected, forwarded and router-originated alike (the router's own DNS,
 * TCP/UDP port 53, excepted). While the tunnel is up
 * the kernel data path encrypts that traffic and libipsec sends it through
 * ipsec0, so the rules only take effect when the tunnel is down. IKE/ESP
 * from the router use the WAN address and are not affected.
 */
void ipsec_write_killswitch_rules(FILE *fp)
{
	char sig[IPSEC_KILLSWITCH_SIG_SZ];
	char local[SZ_128BUF], remote[SZ_128BUF], remotes[SZ_128BUF], name[32];
	char wans[WAN_UNIT_MAX][IFNAMSIZ];
	char *lnext, *rnext, *l, *r;
	const char *router_protos[] = { "-p tcp ! --dport 53", "-p udp ! --dport 53", "-p icmp" };
	int unit, nwan = 0, w, c, dup;

	for (unit = WAN_UNIT_FIRST; unit < WAN_UNIT_MAX; unit++) {
		const char *ifname;

		snprintf(name, sizeof(name), "wan%d_gw_ifname", unit);
		ifname = nvram_safe_get(name);
		if (!_ipsec_killswitch_ifname_valid(ifname))
			continue;
		for (dup = 0, w = 0; w < nwan; w++)
			dup |= !strcmp(wans[w], ifname);
		if (!dup)
			strlcpy(wans[nwan++], ifname, sizeof(wans[0]));
	}
	/* what this firewall carries, for _ipsec_killswitch_sync() */
	_ipsec_killswitch_signature(sig, sizeof(sig));
	f_write_string(IPSEC_KILLSWITCH_STATE, sig, 0, 0600);
	if (!nwan)
		return;

	for (unit = 1; unit <= MAX_PROF_NUM; unit++) {
		if (!_ipsec_killswitch_profile(unit, local, sizeof(local), remote, sizeof(remote)))
			continue;
		lnext = local;
		while ((l = strsep(&lnext, ",")) != NULL) {
			char src[INET_ADDRSTRLEN + 4];
			int len;

			if (!_ipsec_killswitch_prefix(l, src, sizeof(src), &len) || !len)
				continue;
			strlcpy(remotes, remote, sizeof(remotes));
			rnext = remotes;
			while ((r = strsep(&rnext, ",")) != NULL) {
				char net[INET_ADDRSTRLEN + 4], dst[INET_ADDRSTRLEN + 8] = "";

				if (!_ipsec_killswitch_prefix(r, net, sizeof(net), &len))
					continue;
				if (len)
					snprintf(dst, sizeof(dst), " -d %s", net);
				for (w = 0; w < nwan; w++) {
					/* replies to inbound DNAT connections (WAN access to the
					 * web UI, port forwards) carry the LAN address until
					 * POSTROUTING; they are no LAN-originated leak */
					fprintf(fp, "-A FORWARD -s %s%s -o %s -m conntrack ! --ctstate DNAT -m policy --dir out --pol none -j REJECT\n",
						src, dst, wans[w]);
					/* The router's own resolver must keep working, or a
					 * gateway given by name can never be reached again:
					 * DNS is left out of the router rules. */
					for (c = 0; c < 3; c++)
						fprintf(fp, "-A OUTPUT -s %s%s -o %s %s -m conntrack ! --ctstate DNAT -m policy --dir out --pol none -j REJECT\n",
							src, dst, wans[w], router_protos[c]);
				}
			}
		}
	}
}

/* Restart the firewall when the active killswitches differ from those the
 * firewall installed: saving, starting or stopping a client profile only
 * reaches rc_ipsec_set, possibly in a process that never saw the earlier
 * state, so compare with what ipsec_write_killswitch_rules() recorded. */
static int _ipsec_killswitch_sync(void)
{
	char current[IPSEC_KILLSWITCH_SIG_SZ], installed[IPSEC_KILLSWITCH_SIG_SZ];

	_ipsec_killswitch_signature(current, sizeof(current));
	if (f_read_string(IPSEC_KILLSWITCH_STATE, installed, sizeof(installed)) < 0)
		installed[0] = '\0';
	if (!strcmp(current, installed))
		return 0;
	start_firewall(wan_primary_ifunit(), 0);
	return 1;
}

/*
 * IPsec waits for the clock. Kernel XFRM lifetimes run on wall time here
 * (absolute CLOCK_REALTIME timers, get_seconds()), so SAs installed with the
 * clock still near 1970 hard-expire the moment NTP sets it; charon keeps its
 * IKE SA (monotonic) and reports the tunnel up while no SA is left. Peer
 * certificates cannot be validated without the real time either.
 *
 * WAN up before the first NTP sync: rc_ipsec_wan_start() defers the start
 * (IPSEC_WAIT_CLOCK) to the sync, like FRR, with a fallback after
 * IPSEC_CLOCK_FALLBACK seconds for a router that cannot reach NTP (or only
 * through the tunnel). A charon started before the clock was set (that
 * fallback, or a start from the GUI) is marked IPSEC_STARTED_UNSYNCED and
 * restarted once at the sync.
 */
static int _ipsec_enabled(void)
{
	return nvram_get_int("ipsec_server_enable") || nvram_get_int("ipsec_client_enable") ||
	       rc_ipsec_client_profile_enabled()
#ifdef RTCONFIG_INSTANT_GUARD
	       || nvram_get_int("ipsec_ig_enable")
#endif
	       ;
}

/* WAN (re)connected: start or reconfigure IPsec, once the clock is set */
void rc_ipsec_wan_start(void)
{
	char cmd[256];
	char *argv[] = { "sh", "-c", cmd, NULL };
	pid_t pid;

	if (!_ipsec_enabled())
		return;
	if (!nvram_get_int("ntp_ready") && !pids("charon")) {
		if (ipsec_private_dir(FILE_PATH_IPSEC_PRIVATE_DIR) < 0 || f_exists(IPSEC_WAIT_CLOCK))
			return;
		f_write_string(IPSEC_WAIT_CLOCK, "", 0, 0600);
		logmessage("ipsec", "waiting for the clock (NTP) before starting IPsec, at most %d s", IPSEC_CLOCK_FALLBACK);
		/* until the clock is set or the fallback time is over; then start
		 * IPsec if nothing did: rc drops an event ("skip the event") when
		 * it is busy for long, ipsec_clock_set from ntpd included */
		snprintf(cmd, sizeof(cmd),
			"n=0; while [ $n -lt %d ] && [ \"$(nvram get ntp_ready)\" != 1 ]; do sleep 5; n=$((n+5)); done; "
			"sleep 10; pidof charon >/dev/null || service ipsec_clock_set",
			IPSEC_CLOCK_FALLBACK);
		/* in the background: eval() waits, and the caller holds up
		 * udhcpc_wan (and start_ntpd behind it) meanwhile */
		_eval(argv, NULL, 0, &pid);
		return;
	}
	rc_ipsec_config_init();
}

/* "ipsec_clock_set": the clock was set (ntpd_synced) or the wait timed out */
void rc_ipsec_clock_set(void)
{
	FILE *fp;
	int waited = f_exists(IPSEC_WAIT_CLOCK);

	unlink(IPSEC_WAIT_CLOCK);
	if (!_ipsec_enabled())
		return;
	/* not started yet: start now that the clock is set, or after the wait
	 * timed out (it only runs while the WAN is up, from wan_up) */
	if (!pids("charon")) {
		if (nvram_get_int("ntp_ready") || waited) {
			if (!nvram_get_int("ntp_ready"))
				logmessage("ipsec", "clock still not set after %d s: starting IPsec anyway", IPSEC_CLOCK_FALLBACK);
			rc_ipsec_config_init();
		}
		return;
	}
	if (!nvram_get_int("ntp_ready") || !f_exists(IPSEC_STARTED_UNSYNCED))
		return;
	unlink(IPSEC_STARTED_UNSYNCED);
	if (!pids("charon"))
		return;
	fp = ipsec_script_open(FILE_PATH_IPSEC_PRIVATE_DIR "/ipsec_clock.sh", 0);
	if (!fp)
		return;
	logmessage("ipsec", "clock set: restarting IPsec so its kernel SAs use the real time");
	_ipsec_write_charon_stop(fp);
	_ipsec_write_charon_start(fp);
	fclose(fp);
	ipsec_run_script(FILE_PATH_IPSEC_PRIVATE_DIR "/ipsec_clock.sh");
}

static void _rc_ipsec_set(ipsec_conn_status_t conn_status, ipsec_prof_type_t prof_type);

/*
 * rc_ipsec_set() runs in rc (service events, the NTP hook) and in the WAN
 * up/down handlers, each its own process. It rewrites the IPsec config,
 * script and rules files and runs them: one at a time, or one process runs
 * a file the other has just emptied.
 */
void rc_ipsec_set(ipsec_conn_status_t conn_status, ipsec_prof_type_t prof_type)
{
	int lock = file_lock("ipsec-set");

	_rc_ipsec_set(conn_status, prof_type);
	if (lock >= 0)
		file_unlock(lock);
}

static void _rc_ipsec_set(ipsec_conn_status_t conn_status, ipsec_prof_type_t prof_type)
{
    static bool ipsec_start_en = FALSE;
    static bool ipsec_init_done = FALSE;
    static int32_t pre_bitmap_en[2] = {0};
    uint32_t i = 0; //, cur_bitmap_en= 0;
	int prof_count = 0;
    FILE *fp = NULL, *fp1 = NULL;
	char interface[SZ_MIN];
	int unit = 0;
	char word[80], *next;
	uint32_t cur_bitmap_en_p[2]={0};
	char *local_subnet, *local_subnet_total;
	int prof_i = 0, is_duplicate = 0;
	int director_changed;
	int director_rules_changed = 0;
	int kernel_mode_changed = 0;
	/* charon state before this call's script runs (it runs at the end) */
	int charon_was_running = pids("charon") ? 1 : 0;
	int charon_started = 0;	/* by this call's script */
	int clock_hold;
	char tmpStr[20];
	char director_snapshot[8192] = {0};
/* moved to firewall
	int isakmp_port = nvram_get_int("ipsec_isakmp_port");
	int nat_t_port = nvram_get_int("ipsec_nat_t_port");
*/

	if (ipsec_secure_dirs() < 0) {
		logmessage("ipsec", "Cannot secure IPsec directories; configuration stopped");
		return;
	}
	if (ipsec_prepare_config_dirs() < 0)
		return;
	rc_ipsec_nvram_convert_check();
    rc_ipsec_conf_set();
	_ipsec_director_config_snapshot(director_snapshot, sizeof(director_snapshot));
	director_changed = _ipsec_director_config_changed(director_snapshot);
#ifdef RTCONFIG_OPENVPN
	if (!director_changed && _ipsec_director_selective_unit()) {
		director_rules_changed = _ipsec_director_rules_update(_ipsec_director_selective_unit());
		if (director_rules_changed < 0)
			logmessage("ipsec_route", "failed to apply VPN Director rule changes without restarting client");
	}
#endif
    rc_ipsec_secrets_set();
    rc_ipsec_gen_cert(0);
    rc_ipsec_ca_init();
    rc_strongswan_conf_set();
    rc_strongswan_plugin_set();
#if defined(RTCONFIG_QUICKSEC)
	rc_ipsec_topology_set_XML();
#endif
	if ((fp = ipsec_script_open(FILE_PATH_IPSEC_SH, 0)) == NULL){
		DBG(("OPEN %s FAIL!!\n", FILE_PATH_IPSEC_SH));
		return;
	}

	/* written aside and renamed when complete: the firewall replays this
	 * file on every restart, also while it is being rewritten here */
	if ((fp1 = ipsec_script_open(FILE_PATH_IPSEC_IPTABLES_RULE ".new", 0)) == NULL){
		DBG(("OPEN %s FAIL!!\n", FILE_PATH_IPSEC_IPTABLES_RULE));
		fclose(fp);
		return;
	}
		
//#if 0
		charon_start_written = 0;
		/* a settings change (e.g. VPN Director routing at boot) does not
		 * start charon before NTP: WAN up / the clock set start it then,
		 * and SAs made before the clock jump expire at it */
		clock_hold = (conn_status == IPSEC_SET && !nvram_get_int("ntp_ready"));
		if(FALSE == ipsec_start_en && !clock_hold && conn_status != IPSEC_STOP){
		if (!pids("charon"))
			rc_ipsec_start(fp);
        ipsec_start_en = TRUE;
    }
		/* ipsec_start_en only drops when every profile is disabled, so a
		 * charon that died (clock restart, crash, kill) was never started
		 * again. Start it whenever IPsec is enabled and it is not running. */
		else if (!clock_hold && conn_status != IPSEC_STOP && !pids("charon") && _ipsec_enabled())
			rc_ipsec_start(fp);
		charon_started = charon_start_written;
		/* it reads the config just written: no restart for it below */
		if (charon_started)
			pre_samba_prof = samba_prof;
//#endif
    //cur_bitmap_en = cur_bitmap_en_scan();
	get_bitmap_scan((int *) cur_bitmap_en_p);
	//DBG(("rc_ipsec_down_stat>>>> 0x%x, 0x%x\n", cur_bitmap_en_p[0], cur_bitmap_en_p[1]));

	if(cur_bitmap_en_p[0] != 0)
		nvram_set_int("ipsec_client_enable",1);
	else
		nvram_set_int("ipsec_client_enable",0);
        
	unlink(FILE_PATH_IPSEC_UPDOWN);
	if (symlink("/sbin/rc", FILE_PATH_IPSEC_UPDOWN) < 0) {
		fclose(fp1);
		fclose(fp);
		return;
	}
    
	if((nvram_get_int("ipsec_server_enable") == 1 || nvram_get_int("ipsec_client_enable") == 1 )
#ifdef RTCONFIG_INSTANT_GUARD
         || nvram_get_int("ipsec_ig_enable")
#endif
        ){
		/*if(IPSEC_INIT == conn_status){
			if (!pids("starter") && !pids("charon"))
				rc_ipsec_start(fp);
			else	{
				rc_ipsec_stop(fp);
				rc_ipsec_start(fp);
			}
		}
		ipsec_start_en = TRUE;*/

		/* The firewall emits these only if IPsec was already enabled when it
		 * built its rules; keep them in the IPsec rules file as well, which
		 * is replayed on every firewall restart. Without the NAT exemption,
		 * kernel-mode (XFRM) traffic from the router itself is masqueraded
		 * to the WAN address, stops matching the policy and leaves in clear.
		 * "--mode tunnel" keeps these rules distinct from the firewall's own,
		 * so the -D lines never remove those. */
		fprintf(fp1, "iptables -t nat -D POSTROUTING -m policy --dir out --pol ipsec --mode tunnel -j ACCEPT\n");
		fprintf(fp1, "iptables -t nat -I POSTROUTING -m policy --dir out --pol ipsec --mode tunnel -j ACCEPT\n");
		/* TCP through a tunnel: ESP(-in-UDP) adds up to ~80 bytes, so a full
		 * 1460 MSS fragments the outer packets. No other rule clamps it for an
		 * Ethernet WAN (the generic clamp exists only with PPPoE/PPTP/L2TP or
		 * jumbo frames on), and jumbo LAN hosts offer 8960. Kernel data path:
		 * policy match; libipsec: the ipsec0 interface. */
		{
			static const char *ipsec_mss_match[] = {
				"-m policy --pol ipsec --dir out", "-m policy --pol ipsec --dir in",
				"-o ipsec+", "-i ipsec+" };
			int m;

			for (m = 0; m < 4; m++) {
				fprintf(fp1, "iptables -t mangle -D FORWARD %s -p tcp -m tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1361:65535 -j TCPMSS --set-mss 1360\n", ipsec_mss_match[m]);
				fprintf(fp1, "iptables -t mangle -I FORWARD %s -p tcp -m tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1361:65535 -j TCPMSS --set-mss 1360\n", ipsec_mss_match[m]);
			}
		}
		fprintf(fp1, "iptables -D INPUT -m policy --dir in --pol ipsec --mode tunnel -m state --state NEW -j ACCEPT\n");
		/* An accept at the top of INPUT would precede the IPsec server's
		 * per-pool client restrictions (ipsec_block_intranet). With the server
		 * enabled the firewall already has this accept, after those rules. */
		if (!nvram_get_int("ipsec_server_enable")
#ifdef RTCONFIG_INSTANT_GUARD
		    && !nvram_get_int("ipsec_ig_enable")
#endif
		   )
			fprintf(fp1, "iptables -I INPUT -m policy --dir in --pol ipsec --mode tunnel -m state --state NEW -j ACCEPT\n");

		_ipsec_load_modules();

		/* switching between kernel XFRM and libipsec needs a charon restart */
		{
			static int pre_kernel_mode = -1;
			int cur_kernel_mode = ipsec_kernel_mode();

			kernel_mode_changed = (pre_kernel_mode >= 0 && pre_kernel_mode != cur_kernel_mode);
			pre_kernel_mode = cur_kernel_mode;
		}
		/* ipsec must be restart if strongswan.conf changed, or it will not apply the new settings. */
		if((TRUE == ipsec_start_en) && (IPSEC_INIT != conn_status) && !charon_started &&
			(director_changed || kernel_mode_changed ||
			 (0 != strcmp(pre_samba_prof.dns1, samba_prof.dns1) || 0 != strcmp(pre_samba_prof.dns2, samba_prof.dns2) ||
				0 != strcmp(pre_samba_prof.nbios1, samba_prof.nbios1) || 0 != strcmp(pre_samba_prof.nbios2, samba_prof.nbios2)))){
			pre_samba_prof = samba_prof;
			rc_ipsec_restart(fp);
		}
		/* a charon started by this script has just read all of it */
		else if (!charon_started && director_rules_changed <= 0){
			rc_ipsec_rereadall(fp);
			rc_ipsec_reload(fp);
		}
	}
	
	//rc_ipsec_rereadall(fp);
	//rc_ipsec_reload(fp);

	for(prof_count = PROF_CLI; prof_count < PROF_ALL; prof_count++){
		DBG(("rc_ipsec_down_stat>>>> 0x%x,prof_count=%d\n", pre_bitmap_en[prof_count],prof_count));
    	for(i = 0; i < MAX_PROF_NUM; i++){
			if(0 != strlen(prof[prof_count][i].profilename)) {
				if(strcmp(prof[prof_count][i].local_public_interface,"wan") == 0){
					strcpy(interface,nvram_safe_get("wan0_gw_ifname"));
				}
				else if(strcmp(prof[prof_count][i].local_public_interface,"wan2") == 0){
					strcpy(interface,nvram_safe_get("wan1_gw_ifname"));
				}
				else if(strcmp(prof[prof_count][i].local_public_interface,"lan") == 0 ||
					strcmp(prof[prof_count][i].local_public_interface,"dsl") == 0){
					unit = get_wanunit_by_type(strcmp(prof[prof_count][i].local_public_interface,"dsl") == 0 ?
						WANS_DUALWAN_IF_DSL : WANS_DUALWAN_IF_LAN);
					interface[0] = '\0';
					if(unit >= WAN_UNIT_FIRST && unit < WAN_UNIT_MAX){
						snprintf(tmpStr, sizeof(tmpStr), "wan%d_gw_ifname", unit);
						strcpy(interface,nvram_safe_get(tmpStr));
					}
				}
				else if(strcmp(prof[prof_count][i].local_public_interface,"usb") == 0){ 
					foreach(word, nvram_safe_get("wan_ifnames"), next) {
						if (0 == strcmp(word,"usb")){
							break;
						}
						unit ++;
					}
					strcpy(interface,get_wan_ifname(unit));
				}
				if(IPSEC_CONN_EN_UP == prof[prof_count][i].ipsec_conn_en){
					if(0 != strcmp(interface,"")){
						if(VPN_TYPE_HOST_NET == prof[prof_count][i].vpn_type){
							/* Host to Net */
							for(unit = WAN_UNIT_FIRST; unit < WAN_UNIT_MAX; ++unit){
								sprintf(tmpStr,"wan%d_gw_ifname",unit);
								if(0 != strlen(nvram_safe_get(tmpStr)))
									strcpy(interface,nvram_safe_get(tmpStr));
								/* moved to firewall
								fprintf(fp1, "iptables -D INPUT -i %s --protocol esp -j ACCEPT\n", interface);
								fprintf(fp1, "iptables -D INPUT -i %s --protocol ah -j ACCEPT\n", interface);
								fprintf(fp1, "iptables -D INPUT -i %s -p udp --dport %d -j ACCEPT\n", interface, isakmp_port);
								fprintf(fp1, "iptables -D INPUT -i %s -p udp --dport %d -j ACCEPT\n", interface, nat_t_port);
								fprintf(fp1, "iptables -I INPUT -i %s --protocol esp -j ACCEPT\n", interface);
								fprintf(fp1, "iptables -I INPUT -i %s --protocol ah -j ACCEPT\n", interface);
								fprintf(fp1, "iptables -I INPUT -i %s -p udp --dport %d -j ACCEPT\n", interface, isakmp_port);
								fprintf(fp1, "iptables -I INPUT -i %s -p udp --dport %d -j ACCEPT\n", interface, nat_t_port);
								fprintf(fp1, "iptables -D OUTPUT -o %s --protocol esp -j ACCEPT\n", interface);
								fprintf(fp1, "iptables -D OUTPUT -o %s --protocol ah -j ACCEPT\n", interface);
								fprintf(fp1, "iptables -D OUTPUT -o %s -p udp --sport %d -j ACCEPT\n", interface, isakmp_port);
								fprintf(fp1, "iptables -D OUTPUT -o %s -p udp --sport %d -j ACCEPT\n", interface, nat_t_port);
								fprintf(fp1, "iptables -I OUTPUT -o %s --protocol esp -j ACCEPT\n", interface);
								fprintf(fp1, "iptables -I OUTPUT -o %s --protocol ah -j ACCEPT\n", interface);
								fprintf(fp1, "iptables -I OUTPUT -o %s -p udp --sport %d -j ACCEPT\n", interface, isakmp_port);
								fprintf(fp1, "iptables -I OUTPUT -o %s -p udp --sport %d -j ACCEPT\n", interface, nat_t_port);
								fprintf(fp1, "iptables -D INPUT -i %s -s %s -j ACCEPT\n",interface, prof[prof_count][i].virtual_subnet);
								fprintf(fp1, "iptables -I INPUT -i %s -s %s -j ACCEPT\n",interface, prof[prof_count][i].virtual_subnet);
								*/
#ifdef RTCONFIG_BCMARM
								/* mark connect to bypass CTF */
								if (nvram_match("ctf_disable", "0")){
									fprintf(fp1, "iptables -t mangle -D FORWARD -i %s -s %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].virtual_subnet);
									fprintf(fp1, "iptables -t mangle -A FORWARD -i %s -s %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].virtual_subnet);
									fprintf(fp1, "iptables -t mangle -D FORWARD -o %s -d %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].virtual_subnet);
									fprintf(fp1, "iptables -t mangle -A FORWARD -o %s -d %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].virtual_subnet);
								}
#endif
							}
							/* MSS clamp for all tunnels: see the IPsec rules above */
						}
						else{
							/* Net to Net */
							/* moved to firewall
							fprintf(fp1, "iptables -D INPUT -i %s --protocol esp -j ACCEPT\n", interface);
							fprintf(fp1, "iptables -D INPUT -i %s --protocol ah -j ACCEPT\n", interface);
							fprintf(fp1, "iptables -D INPUT -i %s -p udp --dport %d -j ACCEPT\n", interface, isakmp_port);
							fprintf(fp1, "iptables -D INPUT -i %s -p udp --dport %d -j ACCEPT\n", interface, nat_t_port);
							fprintf(fp1, "iptables -I INPUT -i %s --protocol esp -j ACCEPT\n", interface);
							fprintf(fp1, "iptables -I INPUT -i %s --protocol ah -j ACCEPT\n", interface);
							fprintf(fp1, "iptables -I INPUT -i %s -p udp --dport %d -j ACCEPT\n", interface, isakmp_port);
							fprintf(fp1, "iptables -I INPUT -i %s -p udp --dport %d -j ACCEPT\n", interface, nat_t_port);
							fprintf(fp1, "iptables -D OUTPUT -o %s --protocol esp -j ACCEPT\n", interface);
							fprintf(fp1, "iptables -D OUTPUT -o %s --protocol ah -j ACCEPT\n", interface);
							fprintf(fp1, "iptables -D OUTPUT -o %s -p udp --sport %d -j ACCEPT\n", interface, isakmp_port);
							fprintf(fp1, "iptables -D OUTPUT -o %s -p udp --sport %d -j ACCEPT\n", interface, nat_t_port);
							fprintf(fp1, "iptables -I OUTPUT -o %s --protocol esp -j ACCEPT\n", interface);
							fprintf(fp1, "iptables -I OUTPUT -o %s --protocol ah -j ACCEPT\n", interface);
							fprintf(fp1, "iptables -I OUTPUT -o %s -p udp --sport %d -j ACCEPT\n", interface, isakmp_port);
							fprintf(fp1, "iptables -I OUTPUT -o %s -p udp --sport %d -j ACCEPT\n", interface, nat_t_port);
							*/
							local_subnet_total = strdup(prof[prof_count][i].local_subnet);
							while((local_subnet = strsep(&local_subnet_total, ",")) != NULL){
								/* moved to firewall
								fprintf(fp1, "iptables -t nat -D POSTROUTING -s %s -m policy --dir out --pol ipsec -j ACCEPT\n", local_subnet);
								fprintf(fp1, "iptables -t nat -I POSTROUTING -s %s -m policy --dir out --pol ipsec -j ACCEPT\n", local_subnet);
								*/
#ifdef RTCONFIG_BCMARM
								/* mark connect to bypass CTF */
								if (nvram_match("ctf_disable", "0")){
									fprintf(fp1, "iptables -t mangle -D FORWARD -i %s -d %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].local_subnet);
									fprintf(fp1, "iptables -t mangle -A FORWARD -i %s -d %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].local_subnet);
									fprintf(fp1, "iptables -t mangle -D FORWARD -o %s -s %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].local_subnet);
									fprintf(fp1, "iptables -t mangle -A FORWARD -o %s -s %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].local_subnet);
								}
#endif
						    }
						}
						
					}
				}
		if(((IPSEC_START == conn_status) || (IPSEC_INIT == conn_status)) &&  
	           (IPSEC_CONN_EN_UP == prof[prof_count][i].ipsec_conn_en)){

	            if(((uint32_t)(1 << i)) != (pre_bitmap_en[prof_count] & ((uint32_t)(1 << i)))){
						//cur_bitmap_en = cur_bitmap_en_scan();
						get_bitmap_scan((int *) cur_bitmap_en_p);
						if(0 != strcmp(interface,"")){
							/* moved to firewall
							fprintf(fp, "iptables -D INPUT -i %s --protocol esp -j ACCEPT\n", interface);
							fprintf(fp, "iptables -D INPUT -i %s --protocol ah -j ACCEPT\n", interface);
							fprintf(fp, "iptables -D INPUT -i %s -p udp --dport 500 -j ACCEPT\n", interface);
							fprintf(fp, "iptables -D INPUT -i %s -p udp --dport 4500 -j ACCEPT\n", interface);
							fprintf(fp, "iptables -I INPUT -i %s --protocol esp -j ACCEPT\n", interface);
							fprintf(fp, "iptables -I INPUT -i %s --protocol ah -j ACCEPT\n", interface);
							fprintf(fp, "iptables -I INPUT -i %s -p udp --dport 500 -j ACCEPT\n", interface);
							fprintf(fp, "iptables -I INPUT -i %s -p udp --dport 4500 -j ACCEPT\n", interface);
							fprintf(fp, "iptables -D OUTPUT -o %s --protocol esp -j ACCEPT\n", interface);
							fprintf(fp, "iptables -D OUTPUT -o %s --protocol ah -j ACCEPT\n", interface);
							fprintf(fp, "iptables -D OUTPUT -o %s -p udp --sport 500 -j ACCEPT\n", interface);
							fprintf(fp, "iptables -D OUTPUT -o %s -p udp --sport 4500 -j ACCEPT\n", interface);
							fprintf(fp, "iptables -I OUTPUT -o %s --protocol esp -j ACCEPT\n", interface);
							fprintf(fp, "iptables -I OUTPUT -o %s --protocol ah -j ACCEPT\n", interface);
							fprintf(fp, "iptables -I OUTPUT -o %s -p udp --sport 500 -j ACCEPT\n", interface);
							fprintf(fp, "iptables -I OUTPUT -o %s -p udp --sport 4500 -j ACCEPT\n", interface);
							*/

						if(VPN_TYPE_HOST_NET == prof[prof_count][i].vpn_type){
							/* moved to firewall
							fprintf(fp, "iptables -D INPUT -i %s -s %s -j ACCEPT\n",interface,prof[prof_count][i].virtual_subnet);
							fprintf(fp, "iptables -I INPUT -i %s -s %s -j ACCEPT\n",interface,prof[prof_count][i].virtual_subnet);
							*/
#ifdef RTCONFIG_BCMARM
							/* mark connect to bypass CTF */
							/*if (nvram_match("ctf_disable", "0")){
								fprintf(fp, "iptables -t mangle -D FORWARD -i %s -s %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].virtual_subnet);
								fprintf(fp, "iptables -t mangle -A FORWARD -i %s -s %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].virtual_subnet);
								fprintf(fp, "iptables -t mangle -D FORWARD -o %s -d %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].virtual_subnet);
								fprintf(fp, "iptables -t mangle -A FORWARD -o %s -d %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].virtual_subnet);
							}*/
#endif							
						}
						else{
							local_subnet_total = strdup(prof[prof_count][i].local_subnet);
							while((local_subnet = strsep(&local_subnet_total, ",")) != NULL){
								/* moved to firewall
								fprintf(fp, "iptables -t nat -D POSTROUTING -s %s -m policy --dir out --pol ipsec -j ACCEPT\n", local_subnet);
								fprintf(fp, "iptables -t nat -I POSTROUTING -s %s -m policy --dir out --pol ipsec -j ACCEPT\n", local_subnet);
								*/
#ifdef RTCONFIG_BCMARM
								/* mark connect to bypass CTF */
								/*if (nvram_match("ctf_disable", "0")){
									fprintf(fp, "iptables -t mangle -D FORWARD -i %s -d %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].local_subnet);
									fprintf(fp, "iptables -t mangle -A FORWARD -i %s -d %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].local_subnet);
									fprintf(fp, "iptables -t mangle -D FORWARD -o %s -s %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].local_subnet);
									fprintf(fp, "iptables -t mangle -A FORWARD -o %s -s %s -j MARK --set-mark 0x01/0x7\n", interface, prof[prof_count][i].local_subnet);
								}*/
#endif									
						    }
							
						}
						}
						/* no "ipsec up" here: the conn has auto=start, so charon
						 * initiates it when it starts or (re)loads it, and a second
						 * initiation races it into duplicate IKE SAs. Clients that
						 * did not come up are re-initiated at the end. */
            }
				}
				else if((IPSEC_STOP == conn_status) &&
		         (IPSEC_CONN_EN_DOWN == prof[prof_count][i].ipsec_conn_en)){
    				for(prof_i = 0; prof_i < MAX_PROF_NUM; prof_i++){
						while((0 == strcmp(prof[prof_count][i].local_public_interface, prof[prof_count][prof_i].local_public_interface)) && 
							(i != prof_i) && (1 == prof[prof_count][prof_i].ipsec_conn_en)){
							is_duplicate = 1;
							break;
						}
    				}
					if(0 == is_duplicate){
						/* moved to firewall
						fprintf(fp, "iptables -D INPUT -i %s --protocol esp -j ACCEPT\n", interface);
						fprintf(fp, "iptables -D INPUT -i %s --protocol ah -j ACCEPT\n", interface);
						fprintf(fp, "iptables -D INPUT -i %s -p udp --dport 500 -j ACCEPT\n", interface);
						fprintf(fp, "iptables -D INPUT -i %s -p udp --dport 4500 -j ACCEPT\n", interface); 
						fprintf(fp, "iptables -D OUTPUT -o %s --protocol esp -j ACCEPT\n", interface);
						fprintf(fp, "iptables -D OUTPUT -o %s --protocol ah -j ACCEPT\n", interface);
						fprintf(fp, "iptables -D OUTPUT -o %s -p udp --sport 500 -j ACCEPT\n", interface);
						fprintf(fp, "iptables -D OUTPUT -o %s -p udp --sport 4500 -j ACCEPT\n", interface);
						*/
					}
					rc_ipsec_down(fp, i, prof_count);
				}

				if((0 == nvram_get_int("ipsec_server_enable")) && (PROF_SVR == prof_count)
#ifdef RTCONFIG_INSTANT_GUARD
                 && (0 == nvram_get_int("ipsec_ig_enable"))
#endif
                 )
				rc_ipsec_down(fp, i, prof_count);
			
			}
		}
		if (conn_status != IPSEC_SET || ipsec_init_done)
			pre_bitmap_en[prof_count] = cur_bitmap_en_p[prof_count];
	}
	/* rc_ipsec_config_init() runs on every WAN up. A charon started now
	 * (boot, IPsec start) brings its tunnels up by auto=start; re-initiating
	 * as well would race it into duplicate SAs. */
	if ((conn_status == IPSEC_INIT && TRUE == ipsec_start_en && charon_was_running) ||
	    conn_status == IPSEC_START)
		_ipsec_write_client_reinitiate(fp);
	if (conn_status == IPSEC_INIT)
		ipsec_init_done = TRUE;

	if((IPSEC_STOP == conn_status) && (TRUE == ipsec_start_en) && 
		(0 == cur_bitmap_en_p[PROF_CLI] && 0 == cur_bitmap_en_p[PROF_SVR])){
        rc_ipsec_stop(fp);
        ipsec_start_en = FALSE;
	}else if((0 == nvram_get_int("ipsec_server_enable")) && (0 == nvram_get_int("ipsec_client_enable"))
#ifdef RTCONFIG_INSTANT_GUARD
			&& (0 == nvram_get_int("ipsec_ig_enable"))
#endif
	)
    {
        rc_ipsec_stop(fp);
		ipsec_start_en = FALSE;
	}
	
	if(NULL != fp1){
        fclose(fp1);
		rename(FILE_PATH_IPSEC_IPTABLES_RULE ".new", FILE_PATH_IPSEC_IPTABLES_RULE);
    }
	
    if(NULL != fp){
        fclose(fp);
    }
#if defined(RTCONFIG_SOC_IPQ8064) || defined(RTCONFIG_SOC_IPQ8074) || defined(RTCONFIG_SOC_IPQ60XX)
	reinit_ecm(-1);
#endif
	DBG(("rc_ipsec_down_stat<<<< CLI: 0x%x, SVR: 0x%x\n", cur_bitmap_en_p[PROF_CLI],cur_bitmap_en_p[PROF_SVR]));
	if (ipsec_run_script(FILE_PATH_IPSEC_SH) == 0 &&
	    _ipsec_director_config_save(director_snapshot) < 0)
		logmessage("ipsec", "Unable to save VPN Director runtime state");
	DBG(("rc_ipsec_down_stat<<<< CLI: 0x%x, SVR: 0x%x\n", cur_bitmap_en_p[PROF_CLI],cur_bitmap_en_p[PROF_SVR]));
	run_ipsec_firewall_scripts();
	/* IPsec off: its rules (NAT exemption, MSS clamp, CTF bypass marks) are
	 * still in the live tables; a firewall restart drops them */
	if (!_ipsec_killswitch_sync() && conn_status == IPSEC_STOP &&
	    !nvram_get_int("ipsec_server_enable") && !nvram_get_int("ipsec_client_enable")
#ifdef RTCONFIG_INSTANT_GUARD
	    && !nvram_get_int("ipsec_ig_enable")
#endif
	   )
		start_firewall(wan_primary_ifunit(), 0);
#ifdef RTCONFIG_UPNPC_NEW
	add_upnp_port(UPNPC_TYPE_UDP);
#endif /* RTCONFIG_UPNPC_NEW */
    return;
}

/*******************************************************************
* NAME: get_virtual_subnet
* AUTHOR: Renjie Lee
* CREATE DATE: 2021/10/14
* DESCRIPTION: get virtual subnet from nvram_name(ipsec_profile_1 or ipsec_profile_2)
* INPUT: nvram_name:the nvram name of ipsec profile
*        _size:the size of 'output'
* OUTPUT: output:output buffer
* RETURN: subnet string, like "10.10.10" (default value)
* NOTE:
*******************************************************************/
char *get_virtual_subnet(char *nvram_name, char *output, int _size)
{
	char ipsec_profile[1024] = {0};
	char virtual_subnet[32] = {0};

	if((nvram_name) && (nvram_safe_get(nvram_name)))
	{
		snprintf(ipsec_profile, sizeof(ipsec_profile), "%s", nvram_safe_get(nvram_name));
		get_string_in_62(ipsec_profile, 14, virtual_subnet, sizeof(virtual_subnet));
		if(strlen(virtual_subnet) == 0)
		{
			snprintf(virtual_subnet, sizeof(virtual_subnet), "10.10.10");
		}
	}
	else
	{
		snprintf(virtual_subnet, sizeof(virtual_subnet), "10.10.10");
	}

	snprintf(output, _size, "%s", virtual_subnet);
	return output;
}

#ifdef RTCONFIG_VPN_FUSION
static int _get_vpnc_idx_by_prof_idx(int prof_idx)
{
	char *nv = NULL, *nvp = NULL, *b = NULL;
	char *desc, *nv_proto, *nv_unit, *username, *passwd, *active, *vpnc_idx, *region, *conntype;
	int ret = 0;

	nv = nvp = strdup(nvram_safe_get("vpnc_clientlist"));
	if (nv) {
		while ((b = strsep(&nvp, "<"))) {
			if (vstrsep(b, ">", &desc, &nv_proto, &nv_unit, &username, &passwd, &active, &vpnc_idx, &region, &conntype) < 4)
				continue;
			if (!nv_proto || !nv_unit || !vpnc_idx)
				continue;
			if (!strcmp(PROTO_IPSec, nv_proto) && atoi(nv_unit) == prof_idx) {
				ret = atoi(vpnc_idx);
				break;
			}
		}
		free(nv);
	}
	return (ret);
}
#else
int write_ipc_resolv_dnsmasq(FILE* fp_servers)
{
	char buf[64] = {0};
	char ipsec_dns[128] = {0};
	char *next = NULL;
	int added = 0;

	nvram_safe_get_r("ipsec_client_dns", ipsec_dns, sizeof(ipsec_dns));
	foreach (buf, ipsec_dns, next) {
		fprintf(fp_servers, "server=%s\n", buf);
		added = 1;
	}
	return (added);
}
#endif

static void _get_my_ip_by_subnet(const char* subnet, char *ip, size_t len, int v6);

static void _ipsec_log_policy_table(const char *table, const char *tag)
{
	char cmd[256] = {0};

	if (!table || !*table || !tag || !*tag)
		return;

	snprintf(cmd, sizeof(cmd), "ip route show table %s | logger -t %s", table, tag);
	system(cmd);
}

static void _ipsec_lan_exclude_route_set(const char *table)
{
	char lan_class[32] = {0};
	char *lan_ifname = nvram_safe_get("lan_ifname");
	char *lan_ipaddr = nvram_safe_get("lan_ipaddr");

	ip2class(lan_ipaddr, nvram_safe_get("lan_netmask"), lan_class);
	if (*table && *lan_class && *lan_ifname && *lan_ipaddr) {
		eval("ip", "route", "replace", "table", table, lan_class,
		     "dev", lan_ifname, "proto", "kernel", "scope", "link", "src", lan_ipaddr);
	}
}

static void _ipsec_lan_exclude_route_del(const char *table)
{
	char lan_class[32] = {0};
	char *lan_ipaddr = nvram_safe_get("lan_ipaddr");

	ip2class(lan_ipaddr, nvram_safe_get("lan_netmask"), lan_class);
	if (*table && *lan_class)
		eval("ip", "route", "del", "table", table, lan_class);
}

static void _ipsec_cleanup_policy_table_vif_routes(const char *table, const char *vif)
{
	if (!table || !*table || !vif || !*vif)
		return;

	/* Remove stale catch-all routes left by policy-routing teardown. */
	eval("ip", "route", "del", "table", table, "default", "dev", vif);
	eval("ip", "route", "del", "table", table, "0.0.0.0/1", "dev", vif);
	eval("ip", "route", "del", "table", table, "128.0.0.0/1", "dev", vif);
}

/*
 * "ip route add/del <peer> via <gw> dev <if>" collapses to operating on the
 * *default* route when <peer> is empty, because iproute2 treats a missing
 * prefix as "default". strongSwan can invoke the updown "down" event with an
 * empty PLUTO_PEER, which then wipes the WAN default route (via <wan_gateway>
 * dev <wan_if>) and kills the WAN. Only accept a concrete host address.
 */
static int _ipsec_valid_route_host(const char *addr)
{
	if (!addr || !*addr)
		return 0;
	if (strchr(addr, '/'))			/* a subnet, not a host */
		return 0;
	if (!strcmp(addr, "0.0.0.0") || !strcmp(addr, "0.0.0.0/0") ||
	    !strcmp(addr, "default") || !strcmp(addr, "::") || !strcmp(addr, "::/0"))
		return 0;
	return 1;
}

static int _ipsec_valid_route_prefix(const char *prefix)
{
	if (!prefix || !*prefix)
		return 0;
	if (!strcmp(prefix, "0.0.0.0") || !strcmp(prefix, "0.0.0.0/0") ||
	    !strcmp(prefix, "default") || !strcmp(prefix, "::") || !strcmp(prefix, "::/0"))
		return 0;
	return 1;
}

static int _ipsec_valid_ipv4_prefix(const char *prefix)
{
	char value[32];
	char *length;
	const unsigned char *character;
	struct in_addr address;
	unsigned int prefix_length = 0;
	uint32_t mask, host_address;

	if (!prefix || !*prefix || strlen(prefix) >= sizeof(value))
		return 0;
	strlcpy(value, prefix, sizeof(value));
	length = strchr(value, '/');
	if (!length)
		return 0;
	*length++ = '\0';
	if (!*length)
		return 0;
	for (character = (const unsigned char *)length; *character; ++character) {
		if (*character < '0' || *character > '9')
			return 0;
		prefix_length = prefix_length * 10 + (*character - '0');
		if (prefix_length > 32)
			return 0;
	}
	if (!prefix_length || inet_pton(AF_INET, value, &address) != 1)
		return 0;
	mask = ~0U << (32 - prefix_length);
	host_address = ntohl(address.s_addr);
	return (host_address & mask) == host_address;
}

static int _ipsec_valid_ipv4_gateway(const char *gateway)
{
	struct in_addr address;

	return gateway && inet_pton(AF_INET, gateway, &address) == 1 &&
		address.s_addr != INADDR_ANY;
}

#ifdef RTCONFIG_OPENVPN
static int _ipsec_director_state_dir(void)
{
	struct stat st;

	if (mkdir("/tmp/ipsec-director", 0700) < 0 && errno != EEXIST)
		return 0;
	if (lstat("/tmp/ipsec-director", &st) < 0 || !S_ISDIR(st.st_mode) ||
	    st.st_uid != 0 || (st.st_mode & 0700) != 0700 || (st.st_mode & 077) != 0)
		return 0;
	return 1;
}

static int _ipsec_director_rules_set(int unit, char *rules, int add)
{
	char target_name[16], priority[16];
	char *buffer_tmp, *buffer_tmp2, *rule;
	char *enable, *desc, *src, *dst, *target;
	char *lan_ifname = nvram_safe_get("lan_ifname");
	int index = 0, result = 0;

	if (unit < 1 || unit > MAX_PROF_NUM || !*lan_ifname || !rules)
		return -1;
	snprintf(target_name, sizeof(target_name), "IPSEC%d", unit);
	buffer_tmp = buffer_tmp2 = strdup(rules);
	if (!buffer_tmp)
		return -1;
	while (buffer_tmp && (rule = strsep(&buffer_tmp2, "<")) != NULL) {
		if (vstrsep(rule, ">", &enable, &desc, &src, &dst, &target) != 5 ||
		    strcmp(target, target_name))
			continue;
		index++;
		if (strcmp(enable, "1"))
			continue;
		if (!strcmp(src, "0.0.0.0"))
			src = "";
		if (!strcmp(dst, "0.0.0.0"))
			dst = "";
		if (!*src && !*dst)
			continue;

		snprintf(priority, sizeof(priority), "%d", 1000 + index);
		if (*src && *dst)
			result |= eval("ip", "rule", add ? "add" : "del", "pref", priority,
				       "iif", lan_ifname, "from", src, "to", dst, "lookup", "220");
		else if (*src)
			result |= eval("ip", "rule", add ? "add" : "del", "pref", priority,
				       "iif", lan_ifname, "from", src, "lookup", "220");
		else
			result |= eval("ip", "rule", add ? "add" : "del", "pref", priority,
				       "iif", lan_ifname, "to", dst, "lookup", "220");
	}
	free(buffer_tmp);
	return result ? -1 : 0;
}

static int _ipsec_director_rules_read(const char *path, char *rules, size_t size)
{
	FILE *fp;
	size_t length;

	fp = ipsec_state_open(path, 0);
	if (!fp)
		return -1;
	length = fread(rules, 1, size - 1, fp);
	if (ferror(fp) || (length == size - 1 && !feof(fp))) {
		fclose(fp);
		return -1;
	}
	rules[length] = '\0';
	fclose(fp);
	return 0;
}

static int _ipsec_director_rules_save(const char *path, const char *rules)
{
	char temporary[128];
	FILE *fp;
	int written, closed;

	if (snprintf(temporary, sizeof(temporary), "%s.new", path) >= sizeof(temporary))
		return -1;
	if (unlink(temporary) < 0 && errno != ENOENT)
		return -1;
	fp = ipsec_state_open(temporary, 1);
	if (!fp)
		return -1;
	written = fprintf(fp, "%s", rules) >= 0;
	closed = fclose(fp) == 0;
	if (!written || !closed || rename(temporary, path) < 0) {
		unlink(temporary);
		return -1;
	}
	return 0;
}

static int _ipsec_director_rules_update(int unit)
{
	char state_path[96], rules_path[96], state[128] = {0};
	char saved_peer[64] = {0}, previous[8000] = {0}, current[8000] = {0};
	FILE *fp;
	int refs = 0, lock, result = -1;
	char extra;

	if (unit < 1 || unit > MAX_PROF_NUM || !_ipsec_director_state_dir())
		return -1;
	snprintf(state_path, sizeof(state_path), "/tmp/ipsec-director/state-%d", unit);
	snprintf(rules_path, sizeof(rules_path), "/tmp/ipsec-director/rules-%d", unit);
	lock = file_lock("ipsec-director");
	if (lock < 0)
		return -1;
	errno = 0;
	fp = ipsec_state_open(state_path, 0);
	if (!fp) {
		result = (errno == ENOENT) ? 0 : -1;
		goto done;
	}
	if (!fgets(state, sizeof(state), fp) ||
	    sscanf(state, "%d %63s %c", &refs, saved_peer, &extra) != 2 ||
	    refs < 1 || refs > 1024 || !_ipsec_valid_route_host(saved_peer)) {
		fclose(fp);
		logmessage("ipsec_route", "invalid VPN Director state while updating client %d", unit);
		goto done;
	}
	fclose(fp);
	if (_ipsec_director_rules_read(rules_path, previous, sizeof(previous)) < 0) {
		logmessage("ipsec_route", "cannot read VPN Director rules while updating client %d", unit);
		goto done;
	}
	ovpn_get_ipsec_policy_rules(unit, current, sizeof(current));
	if (!strcmp(previous, current)) {
		result = 0;
		goto done;
	}
	if (_ipsec_director_rules_set(unit, previous, 0) < 0) {
		_ipsec_director_rules_set(unit, previous, 1);
		logmessage("ipsec_route", "cannot remove existing VPN Director rules for client %d", unit);
		goto done;
	}
	if (_ipsec_director_rules_set(unit, current, 1) < 0) {
		_ipsec_director_rules_set(unit, current, 0);
		_ipsec_director_rules_set(unit, previous, 1);
		logmessage("ipsec_route", "cannot install updated VPN Director rules for client %d", unit);
		goto done;
	}
	if (_ipsec_director_rules_save(rules_path, current) < 0) {
		_ipsec_director_rules_set(unit, current, 0);
		_ipsec_director_rules_set(unit, previous, 1);
		logmessage("ipsec_route", "cannot save updated VPN Director rules for client %d", unit);
		goto done;
	}
	result = 1;
done:
	file_unlock(lock);
	return result;
}

static int _ipsec_director_state_save(const char *path, int refs, const char *peer)
{
	char temp[96];
	FILE *fp;
	int write_ok;

	snprintf(temp, sizeof(temp), "%s.tmp", path);
	if (unlink(temp) < 0 && errno != ENOENT)
		return -1;
	fp = ipsec_state_open(temp, 1);
	if (!fp)
		return -1;
	write_ok = fprintf(fp, "%d %s\n", refs, peer) >= 0;
	if (fclose(fp) != 0)
		write_ok = 0;
	if (!write_ok || rename(temp, path) < 0) {
		unlink(temp);
		return -1;
	}
	return 0;
}

static void _ipsec_director_policy_lifecycle(int unit, int up, const char *peer)
{
	char state_path[96], rules_path[96], state[128] = {0};
	char saved_peer[64] = {0}, rules[8000] = {0};
	FILE *fp;
	int refs = 0, lock;
	int rules_result, peer_result;
	size_t rules_length;
	char extra;

	struct in_addr peer_addr;

	if (unit < 1 || unit > MAX_PROF_NUM || (up && _ipsec_director_selective_unit() != unit) ||
	    !_ipsec_director_state_dir())
		return;
	if (up && (!peer || inet_pton(AF_INET, peer, &peer_addr) != 1))
		return;
	snprintf(state_path, sizeof(state_path), "/tmp/ipsec-director/state-%d", unit);
	snprintf(rules_path, sizeof(rules_path), "/tmp/ipsec-director/rules-%d", unit);
	lock = file_lock("ipsec-director");
	if (lock < 0)
		return;
	errno = 0;
	fp = ipsec_state_open(state_path, 0);
	if (fp) {
		if (!fgets(state, sizeof(state), fp) ||
		    sscanf(state, "%d %63s %c", &refs, saved_peer, &extra) != 2 ||
		    refs < 1 || refs > 1024 || !_ipsec_valid_route_host(saved_peer)) {
			fclose(fp);
			logmessage("ipsec_route", "invalid VPN Director state for client %d", unit);
			goto done;
		}
		fclose(fp);
	} else if (errno != ENOENT) {
		logmessage("ipsec_route", "cannot read VPN Director state for client %d", unit);
		goto done;
	}

	if (up) {
		if (refs == 0) {
			if (!_ipsec_valid_route_host(peer))
				goto done;
			ovpn_get_ipsec_policy_rules(unit, rules, sizeof(rules));
			if (f_write(rules_path, rules, strlen(rules), 0, S_IRUSR | S_IWUSR) < 0)
				goto done;
			if (_ipsec_director_rules_set(unit, rules, 1) < 0) {
				_ipsec_director_rules_set(unit, rules, 0);
				unlink(rules_path);
				logmessage("ipsec_route", "failed to install VPN Director rules for client %d", unit);
				goto done;
			}
			if (eval("ip", "rule", "add", "pref", "102", "to", peer, "lookup", "main")) {
				_ipsec_director_rules_set(unit, rules, 0);
				unlink(rules_path);
				logmessage("ipsec_route", "failed to add VPN peer bypass for client %d", unit);
				goto done;
			}
			strlcpy(saved_peer, peer, sizeof(saved_peer));
		}
		if (refs >= 1024)
			goto done;
		refs++;
		if (_ipsec_director_state_save(state_path, refs, saved_peer) < 0) {
			if (refs == 1) {
				fp = ipsec_state_open(rules_path, 0);
				if (fp) {
					rules_length = fread(rules, 1, sizeof(rules) - 1, fp);
					rules[rules_length] = '\0';
					fclose(fp);
					_ipsec_director_rules_set(unit, rules, 0);
					unlink(rules_path);
				}
				eval("ip", "rule", "del", "pref", "102", "to", saved_peer, "lookup", "main");
			}
			logmessage("ipsec_route", "failed to save IPsec Director state for client %d", unit);
		}
	} else if (refs > 0) {
		if (refs > 1) {
			if (_ipsec_director_state_save(state_path, refs - 1, saved_peer) < 0)
				logmessage("ipsec_route", "failed to update VPN Director state for client %d", unit);
		} else {
			fp = ipsec_state_open(rules_path, 0);
			if (!fp) {
				logmessage("ipsec_route", "cannot read VPN Director rules for client %d", unit);
				goto done;
			}
			rules_length = fread(rules, 1, sizeof(rules) - 1, fp);
			if (ferror(fp) || (rules_length == sizeof(rules) - 1 && !feof(fp))) {
				fclose(fp);
				logmessage("ipsec_route", "invalid VPN Director rules for client %d", unit);
				goto done;
			}
			rules[rules_length] = '\0';
			fclose(fp);
			rules_result = _ipsec_director_rules_set(unit, rules, 0);
			peer_result = eval("ip", "rule", "del", "pref", "102", "to", saved_peer, "lookup", "main");
			if (rules_result < 0 || peer_result) {
				logmessage("ipsec_route", "failed to remove VPN Director rules for client %d", unit);
				goto done;
			}
			unlink(rules_path);
			unlink(state_path);
		}
	}
done:
	file_unlock(lock);
}

void rc_ipsec_reapply_director_rules(void)
{
	int unit, lock, refs;
	char state_path[96], rules_path[96], state[128] = {0};
	char peer[64] = {0}, rules[8000] = {0}, extra;
	FILE *fp;

	if (!_ipsec_director_state_dir())
		return;
	for (unit = 1; unit <= MAX_PROF_NUM; unit++) {
		snprintf(state_path, sizeof(state_path), "/tmp/ipsec-director/state-%d", unit);
		snprintf(rules_path, sizeof(rules_path), "/tmp/ipsec-director/rules-%d", unit);
		lock = file_lock("ipsec-director");
		if (lock < 0)
			continue;
		errno = 0;
		fp = ipsec_state_open(state_path, 0);
		if (!fp) {
			if (errno != ENOENT)
				logmessage("ipsec_route", "cannot read VPN Director state for client %d", unit);
			file_unlock(lock);
			continue;
		}
		if (!fgets(state, sizeof(state), fp) ||
		    sscanf(state, "%d %63s %c", &refs, peer, &extra) != 2 ||
		    refs < 1 || refs > 1024 || !_ipsec_valid_route_host(peer)) {
			fclose(fp);
			logmessage("ipsec_route", "invalid VPN Director state while restoring client %d", unit);
			file_unlock(lock);
			continue;
		}
		fclose(fp);
		if (_ipsec_director_rules_read(rules_path, rules, sizeof(rules)) < 0) {
			logmessage("ipsec_route", "cannot read VPN Director rules while restoring client %d", unit);
			file_unlock(lock);
			continue;
		}
		_ipsec_director_rules_set(unit, rules, 0);
		if (_ipsec_director_rules_set(unit, rules, 1) < 0)
			logmessage("ipsec_route", "failed to restore VPN Director rules for client %d", unit);
		eval("ip", "rule", "del", "pref", "102", "to", peer, "lookup", "main");
		if (eval("ip", "rule", "add", "pref", "102", "to", peer, "lookup", "main"))
			logmessage("ipsec_route", "failed to restore VPN peer bypass for client %d", unit);
		file_unlock(lock);
	}
}
#endif

static void _ipsec_lan_bypass_rule_del(void)
{
	char lan_class[32] = {0};
	char *lan_ipaddr = nvram_safe_get("lan_ipaddr");
	int i;

	ip2class(lan_ipaddr, nvram_safe_get("lan_netmask"), lan_class);
	if (!*lan_class)
		return;

	/* Remove duplicates that may have been left by repeated reconnects. */
	for (i = 0; i < 4; ++i) {
		eval("ip", "rule", "del", "pref", "100", "to", lan_class, "lookup", "main");
		eval("ip", "rule", "del", "pref", "101", "from", lan_class, "to", lan_class, "lookup", "main");
	}
}

static void _ipsec_lan_bypass_rule_set(void)
{
	char lan_class[32] = {0};
	char *lan_ipaddr = nvram_safe_get("lan_ipaddr");

	ip2class(lan_ipaddr, nvram_safe_get("lan_netmask"), lan_class);
	if (!*lan_class)
		return;

	_ipsec_lan_bypass_rule_del();
	eval("ip", "rule", "add", "pref", "100", "to", lan_class, "lookup", "main");
	eval("ip", "rule", "add", "pref", "101", "from", lan_class, "to", lan_class, "lookup", "main");
}

static void _ipsec_set_rp_filter(const char *ifname, const char *value)
{
	char path[128] = {0};

	if (!ifname || !*ifname || !value || !*value)
		return;

	snprintf(path, sizeof(path), "/proc/sys/net/ipv4/conf/%s/rp_filter", ifname);
	f_write_string(path, value, 0, 0);
}

static void _ipsec_tune_rpf_for_vti(const char *lan_ifname, const char *vif)
{
	/*
	 * Route-based tunnels with table 220 policy-routing can fail return-path
	 * validation for forwarded LAN flows unless rp_filter is disabled.
	 */
	_ipsec_set_rp_filter("all", "0");
	_ipsec_set_rp_filter("default", "0");
	if (lan_ifname && *lan_ifname)
		_ipsec_set_rp_filter(lan_ifname, "0");
	if (vif && *vif)
		_ipsec_set_rp_filter(vif, "0");
}

static int _ipsec_get_wan_underlay(char *wan_if, char *gateway, size_t size,
		char *wan_net)
{
	int wan_unit = wan_ifunit(wan_if);
	char prefix[16];
	struct in_addr address, mask;
	uint32_t mask_bits;

	snprintf(prefix, sizeof(prefix), "wan%d_", wan_primary_ifunit());
	snprintf(gateway, size, "%s", nvram_pf_safe_get(prefix, "gateway"));
	if (wan_unit < WAN_UNIT_FIRST || wan_unit >= WAN_UNIT_MAX ||
	    wan_unit != get_wanunit_by_type(WANS_DUALWAN_IF_LAN))
		return 0;
	snprintf(prefix, sizeof(prefix), "wan%d_", wan_unit);
	snprintf(gateway, size, "%s", nvram_pf_safe_get(prefix, "gateway"));
	if (inet_pton(AF_INET, nvram_pf_safe_get(prefix, "ipaddr"), &address) != 1 ||
	    address.s_addr == INADDR_ANY ||
	    inet_pton(AF_INET, nvram_pf_safe_get(prefix, "netmask"), &mask) != 1)
		return 0;
	mask_bits = ntohl(mask.s_addr);
	if (!mask_bits || ((~mask_bits) & ((~mask_bits) + 1)))
		return 0;
	ip2class(nvram_pf_safe_get(prefix, "ipaddr"), nvram_pf_safe_get(prefix, "netmask"), wan_net);
	return 1;
}

static int _ipsec_wan_rules(const char *action, const char *pref,
		const char *network, const char *gateway)
{
	struct in_addr address;
	int ret;

	ret = eval("ip", "-4", "rule", action, "pref", pref, "to", network, "lookup", "main");
	if (inet_pton(AF_INET, gateway, &address) == 1 && address.s_addr != INADDR_ANY)
		ret |= eval("ip", "-4", "rule", action, "pref", pref, "to", gateway, "lookup", "main");
	return ret;
}

static void _ipsec_underlay_bypass_rules(int unit, int up, int ethernet_wan,
		const char *gateway, const char *wan_net)
{
	char pref[16], path[128], temporary[136], refs_token[16], extra;
	char network[32] = {0}, saved_gateway[16] = {0};
	unsigned int refs = 0;
	unsigned long parsed_refs;
	char *end;
	int lock, written, install;
	FILE *fp;

	if (unit < 1 || unit > MAX_PROF_NUM)
		return;
	lock = file_lock("ipsec-wan");
	if (lock < 0)
		return;
	snprintf(pref, sizeof(pref), "%d", 130 + unit);
	if (ipsec_private_dir(FILE_PATH_IPSEC_PRIVATE_DIR) < 0)
		goto done;
	snprintf(path, sizeof(path), FILE_PATH_IPSEC_PRIVATE_DIR "/ipsec-wan-%d", unit);
	snprintf(temporary, sizeof(temporary), "%s.new", path);
	fp = ipsec_state_open(path, 0);
	if (fp) {
		if (fscanf(fp, "%15s %31s %15s %c", refs_token, network,
			   saved_gateway, &extra) != 3) {
			refs = 0;
			network[0] = '\0';
			saved_gateway[0] = '\0';
		} else {
			for (end = refs_token; *end >= '0' && *end <= '9'; ++end)
				;
			if (end == refs_token || *end) {
				parsed_refs = 0;
			} else {
				parsed_refs = strtoul(refs_token, &end, 10);
				if (*end)
					parsed_refs = 0;
			}
			if (!parsed_refs || parsed_refs > 1024 ||
			    !_ipsec_valid_ipv4_prefix(network) ||
			    (strcmp(saved_gateway, "-") &&
			     !_ipsec_valid_ipv4_gateway(saved_gateway))) {
				refs = 0;
				network[0] = '\0';
				saved_gateway[0] = '\0';
			} else {
				refs = parsed_refs;
			}
		}
		fclose(fp);
	}
	if (!refs && (!up || !ethernet_wan))
		goto done;
	if (!up || !ethernet_wan) {
		if (!ethernet_wan && up)
			refs = 0;
		else
			--refs;
		if (!refs) {
			_ipsec_wan_rules("del", pref, network, saved_gateway);
			unlink(path);
			goto done;
		}
	}
	else {
		install = !refs || strcmp(network, wan_net) ||
			strcmp(saved_gateway, *gateway ? gateway : "-");
		if (refs && install)
			_ipsec_wan_rules("del", pref, network, saved_gateway);
		snprintf(network, sizeof(network), "%s", wan_net);
		snprintf(saved_gateway, sizeof(saved_gateway), "%s", *gateway ? gateway : "-");
		if (install && _ipsec_wan_rules("add", pref, network, saved_gateway))
			goto failed;
		++refs;
	}
	if (unlink(temporary) < 0 && errno != ENOENT)
		goto failed;
	fp = ipsec_state_open(temporary, 1);
	if (!fp)
		goto failed;
	written = fprintf(fp, "%u %s %s\n", refs, network, saved_gateway);
	if (fclose(fp) || written < 0 || rename(temporary, path))
		goto failed;
	goto done;

failed:
	_ipsec_wan_rules("del", pref, network, saved_gateway);
	unlink(path);
	unlink(temporary);
	logmessage("ipsec_route", "cannot retain Ethernet WAN exclusions for client %d", unit);
done:
	file_unlock(lock);
}

/*
 * Kernel mode, host-to-net client: the kernel policy only covers the virtual
 * IP, so LAN traffic for the peer network is SNATed to it (XFRM is looked up
 * again after NAT) and kept out of the CTF fast path, which would bypass XFRM.
 * The rules also go into the IPsec rules file so that a firewall restart
 * reapplies them.
 */
#define IPSEC_KCLI_RULES 3

static int _ipsec_kernel_cli_argv(int rule, const char *op, char **argv,
		char *lan_class, const char *lan_ifname, const char *wan_if,
		const char *peer, const char *vip)
{
	int n = 0;

	argv[n++] = "iptables";
	argv[n++] = "-t";
	argv[n++] = rule ? "mangle" : "nat";
	argv[n++] = (char *)op;
	if (rule == 0) {
		argv[n++] = "POSTROUTING";
		argv[n++] = "-s"; argv[n++] = lan_class;
		if (peer) { argv[n++] = "-d"; argv[n++] = (char *)peer; }
		argv[n++] = "-o"; argv[n++] = (char *)wan_if;
		argv[n++] = "-j"; argv[n++] = "SNAT";
		argv[n++] = "--to-source"; argv[n++] = (char *)vip;
	} else {
		argv[n++] = "FORWARD";
		argv[n++] = "-i"; argv[n++] = (char *)(rule == 1 ? lan_ifname : wan_if);
		argv[n++] = "-o"; argv[n++] = (char *)(rule == 1 ? wan_if : lan_ifname);
		if (peer) { argv[n++] = rule == 1 ? "-d" : "-s"; argv[n++] = (char *)peer; }
		argv[n++] = "-j"; argv[n++] = "MARK";
		argv[n++] = "--set-mark"; argv[n++] = "0x01/0x7";
	}
	argv[n] = NULL;
	return n;
}

static void _ipsec_kernel_cli_rules(const char *wan_if, const char *peer_net,
		const char *vip, int add)
{
	char lan_class[32] = {0}, line[256], expr[160];
	char *argv[24];
	const char *lan_ifname = nvram_safe_get("lan_ifname");
	const char *peer = NULL;
	FILE *fp = NULL;
	int rule, i, n;

	ip2class(nvram_safe_get("lan_ipaddr"), nvram_safe_get("lan_netmask"), lan_class);
	if (!*lan_class || !*lan_ifname || !wan_if || !*wan_if || !vip ||
	    !_ipsec_valid_route_host(vip))
		return;
	if (peer_net && *peer_net && strcmp(peer_net, "0.0.0.0/0")) {
		if (!_ipsec_valid_ipv4_prefix(peer_net))
			return;
		peer = peer_net;
	}

	if (add)
		fp = ipsec_script_open(FILE_PATH_IPSEC_IPTABLES_RULE, 1);
	for (rule = 0; rule < IPSEC_KCLI_RULES; rule++) {
		n = _ipsec_kernel_cli_argv(rule, "-D", argv, lan_class, lan_ifname, wan_if, peer, vip);
		for (i = 0; i < 4 && _eval(argv, NULL, 0, NULL) == 0; i++)
			;
		if (!add)
			continue;
		/* rules file: delete then insert, like the other entries there */
		if (fp) {
			for (i = 0; i < 2; i++) {
				int j;

				argv[3] = i ? "-I" : "-D";
				line[0] = '\0';
				for (j = 0; j < n; j++) {
					strlcat(line, argv[j], sizeof(line));
					strlcat(line, j + 1 < n ? " " : "", sizeof(line));
				}
				fprintf(fp, "%s\n", line);
			}
		}
		argv[3] = "-I";
		_eval(argv, NULL, 0, NULL);
	}
	if (fp)
		fclose(fp);

	if (!add) {
		/* drop this tunnel's lines from the rules file */
		snprintf(expr, sizeof(expr), "/--to-source %s$/d", vip);
		eval("sed", "-i", expr, FILE_PATH_IPSEC_IPTABLES_RULE);
		snprintf(expr, sizeof(expr), "/FORWARD -i %s -o %s.*--set-mark 0x01\\/0x7$/d", lan_ifname, wan_if);
		eval("sed", "-i", expr, FILE_PATH_IPSEC_IPTABLES_RULE);
		snprintf(expr, sizeof(expr), "/FORWARD -i %s -o %s.*--set-mark 0x01\\/0x7$/d", wan_if, lan_ifname);
		eval("sed", "-i", expr, FILE_PATH_IPSEC_IPTABLES_RULE);
	}
}

static void _ipsec_updown_host_net_cli(int unit)
{
	char vif[IFNAMSIZ] = {0};
	char lan_ifname[IFNAMSIZ] = {0};
	char *verb = safe_getenv("PLUTO_VERB");
	char *addr_peer = safe_getenv("PLUTO_PEER");
	char *addr_me = safe_getenv("PLUTO_ME");
	int v6 = is_valid_ip6(addr_peer);
	char nv[16] = {0};
	char wan_gateway[64] = {0};
	char *wan_if = safe_getenv("PLUTO_INTERFACE");
	char *my_ip4 = getenv("PLUTO_MY_SOURCEIP4_1");
	char *my_ip6 = getenv("PLUTO_MY_SOURCEIP6_1");
	char buf[128] = {0};
	char *peer_net = safe_getenv("PLUTO_PEER_CLIENT");
	char *my_net = safe_getenv("PLUTO_MY_CLIENT");
	char *dns4_1 = getenv("PLUTO_DNS4_1");
	char *dns4_2 = getenv("PLUTO_DNS4_2");
	FILE *fp;
#ifdef RTCONFIG_VPN_FUSION
	int vpnc_idx = 0;
	char table_str[8] = {0};
#endif

	snprintf(vif, sizeof(vif), "%s%d", IPSEC_CLI_IF_PREFIX, unit);
	snprintf(lan_ifname, sizeof(lan_ifname), "%s", nvram_safe_get("lan_ifname"));
	if (v6) {
		snprintf(wan_gateway, sizeof(wan_gateway), "%s", ipv6_gateway_address());
		snprintf(buf, sizeof(buf), "/proc/sys/net/ipv6/conf/%s/disable_policy", vif);
	}
	else {
		snprintf(nv, sizeof(nv), "wan%d_gateway", wan_primary_ifunit());
		snprintf(wan_gateway, sizeof(wan_gateway), "%s", nvram_safe_get(nv));
		snprintf(buf, sizeof(buf), "/proc/sys/net/ipv4/conf/%s/disable_policy", vif);
	}

	if (strstr(verb, "up")) {
		// tunnel interface
		eval("ip", "link", "add", vif, "type", v6 ? "vti6":"vti"
			, "local", addr_me, "remote", addr_peer);
		if (my_ip4)
			eval("ip", "addr", "add", my_ip4, "dev", vif);
		if (my_ip6)
			eval("ip", "addr", "add", my_ip6, "dev", vif);
		eval("ip", "link", "set", vif, "up");
		// disable policy
		f_write_string(buf, "1", 0, 0);
		// relax rp_filter for policy-routed route-based tunnel traffic
		_ipsec_tune_rpf_for_vti(lan_ifname, vif);
		// always keep LAN destinations local before rule 220 catch-all
		_ipsec_lan_bypass_rule_set();
		// kernel mode: LAN reaches the peer through SNAT to the virtual IP
		if (ipsec_kernel_mode() && !v6)
			_ipsec_kernel_cli_rules(wan_if, peer_net, my_ip4, 1);
		// nat
		eval("iptables", "-t", "nat", "-A", "POSTROUTING", "-o", vif, "!", "-s", my_ip4, "-j", "MASQUERADE");
		// allow LAN clients to traverse the route-based IPsec interface
		if (*lan_ifname) {
			eval("iptables", "-I", "FORWARD", "-i", lan_ifname, "-o", vif, "-j", "ACCEPT");
			eval("iptables", "-I", "FORWARD", "-i", vif, "-o", lan_ifname, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT");
		#ifdef RTCONFIG_BCMARM
			if (nvram_match("ctf_disable", "0")) {
				eval("iptables", "-t", "mangle", "-A", "FORWARD", "-i", lan_ifname, "-o", vif, "-j", "MARK", "--set-mark", "0x01/0x7");
				eval("iptables", "-t", "mangle", "-A", "FORWARD", "-i", vif, "-o", lan_ifname, "-j", "MARK", "--set-mark", "0x01/0x7");
			}
		#endif
		}
		fp = ipsec_script_open(FILE_PATH_IPSEC_IPTABLES_RULE, 1);
		if (fp) {
			fprintf(fp, "iptables -t nat -D POSTROUTING -o %s ! -s %s -j MASQUERADE\n", vif, my_ip4);
			fprintf(fp, "iptables -t nat -A POSTROUTING -o %s ! -s %s -j MASQUERADE\n", vif, my_ip4);
			if (*lan_ifname) {
				fprintf(fp, "iptables -D FORWARD -i %s -o %s -j ACCEPT\n", lan_ifname, vif);
				fprintf(fp, "iptables -I FORWARD -i %s -o %s -j ACCEPT\n", lan_ifname, vif);
				fprintf(fp, "iptables -D FORWARD -i %s -o %s -m state --state RELATED,ESTABLISHED -j ACCEPT\n", vif, lan_ifname);
				fprintf(fp, "iptables -I FORWARD -i %s -o %s -m state --state RELATED,ESTABLISHED -j ACCEPT\n", vif, lan_ifname);
			#ifdef RTCONFIG_BCMARM
				if (nvram_match("ctf_disable", "0")) {
					fprintf(fp, "iptables -t mangle -D FORWARD -i %s -o %s -j MARK --set-mark 0x01/0x7\n", lan_ifname, vif);
					fprintf(fp, "iptables -t mangle -A FORWARD -i %s -o %s -j MARK --set-mark 0x01/0x7\n", lan_ifname, vif);
					fprintf(fp, "iptables -t mangle -D FORWARD -i %s -o %s -j MARK --set-mark 0x01/0x7\n", vif, lan_ifname);
					fprintf(fp, "iptables -t mangle -A FORWARD -i %s -o %s -j MARK --set-mark 0x01/0x7\n", vif, lan_ifname);
				}
			#endif
			}
			fclose(fp);
		}
#ifdef RTCONFIG_VPN_FUSION
		vpnc_idx = _get_vpnc_idx_by_prof_idx(unit);
		if (vpnc_idx) {
			snprintf(table_str, sizeof(table_str), "%d", vpnc_idx);
			{// copy from main
				char cmd[128] = {0};
				eval("ip", "route", "flush", "table", table_str);
				system("ip route show table main > /tmp/route_tmp");
				fp = fopen("/tmp/route_tmp", "r");
				if(fp) {
					while(fgets(buf, sizeof(buf), fp)) {
						snprintf(cmd, sizeof(cmd), "ip route add %s table %s ", trim_r(buf), table_str);
						//_dprintf("[%s]\n", cmd);
						system(cmd);
					}
					fclose(fp);
				}
				unlink("/tmp/route_tmp");
			}
			// server route
			if (_ipsec_valid_route_host(addr_peer)) {
				logmessage("ipsec_route", "Adding server route: %s via %s dev %s table %s", addr_peer, wan_gateway, wan_if, table_str);
				eval("ip", "route", "add", addr_peer, "via", wan_gateway, "dev", wan_if, "table", table_str);
			}
			else
				logmessage("ipsec_route", "skip server route add: invalid peer address '%s' table %s", addr_peer, table_str);
			
			// Keep local traffic local and always exclude LAN subnet from tunnel routing.
			int local_route_added = 0;
			if (my_net && *my_net) {
				char my_srcip[64] = {0};
				_get_my_ip_by_subnet(my_net, my_srcip, sizeof(my_srcip), v6);
				if (*my_srcip) {
					logmessage("ipsec_route", "Adding local subnet route: %s src %s table %s", my_net, my_srcip, table_str);
					eval("ip", "route", "add", my_net, "proto", "static", "src", my_srcip, "table", table_str);
					local_route_added = 1;
				}
			}
			_ipsec_lan_exclude_route_set(table_str);
			// Fallback: add LAN route only if my_net route wasn't added
			if (!local_route_added) {
				char lan_class[32] = {0};
				char *lan_ifname = nvram_safe_get("lan_ifname");
				char *lan_ipaddr = nvram_safe_get("lan_ipaddr");
				ip2class(lan_ipaddr, nvram_safe_get("lan_netmask"), lan_class);
				if (*lan_class && *lan_ifname && *lan_ipaddr) {
					logmessage("ipsec_route", "Adding LAN route (fallback): %s dev %s src %s table %s", lan_class, lan_ifname, lan_ipaddr, table_str);
					eval("ip", "route", "add", lan_class, "dev", lan_ifname, "proto", "kernel", "scope", "link", "src", lan_ipaddr, "table", table_str);
				}
			}
			
			// server subnet
			if (!strcmp(peer_net, "0.0.0.0/0")) {
				eval("ip", "route", "add", "0.0.0.0/1", "dev", vif, "table", table_str);
				eval("ip", "route", "add", "128.0.0.0/1", "dev", vif, "table", table_str);
			}
			else {
				eval("ip", "route", "add", peer_net, "dev", vif, "table", table_str);
			}
			// vpnc dns
			snprintf(nv, sizeof(nv), "vpnc%d_dns", vpnc_idx);
			if (dns4_1 && dns4_2)
				snprintf(buf, sizeof(buf), "%s %s", dns4_1, dns4_2);
			else if (dns4_1)
				snprintf(buf, sizeof(buf), "%s", dns4_1);
			else
				memset(buf, 0, sizeof(buf));
			nvram_set(nv, buf);
			if (dns4_1)
				eval("ip", "route", "add", dns4_1, "dev", vif, "table", table_str);
			if (dns4_2)
				eval("ip", "route", "add", dns4_2, "dev", vif, "table", table_str);
			// vpnc ifname
			snprintf(nv, sizeof(nv), "vpnc%d_ifname", vpnc_idx);
			nvram_set(nv, vif);
			// vpnc ipaddr
			snprintf(nv, sizeof(nv), "vpnc%d_ipaddr", vpnc_idx);
			nvram_set(nv, my_ip4);
			// vpnc up
			vpnc_init();
			vpnc_up(vpnc_idx, vif);
		}
		else {
			cprintf("%s: wrong vpnc profile\n", __FUNCTION__);
		}
#else
		// server route
		if (_ipsec_valid_route_host(addr_peer))
			eval("ip", "route", "add", addr_peer, "via", wan_gateway, "dev", wan_if);
		else
			logmessage("ipsec_route", "skip server route add: invalid peer address '%s'", addr_peer);
		// server subnet
		if (!strcmp(peer_net, "0.0.0.0/0")) {
			eval("ip", "route", "add", "0.0.0.0/1", "dev", vif);
			eval("ip", "route", "add", "128.0.0.0/1", "dev", vif);
		}
		else {
			eval("ip", "route", "add", peer_net, "dev", vif);
		}
		// dns
		if (dns4_1 && dns4_2)
			snprintf(buf, sizeof(buf), "%s %s", dns4_1, dns4_2);
		else if (dns4_1)
			snprintf(buf, sizeof(buf), "%s", dns4_1);
		else
			memset(buf, 0, sizeof(buf));
		nvram_set("ipsec_client_dns", buf);
		update_resolvconf();
		// Charon may install LAN subnet into ipsec interface in table 220; force LAN back to br0.
		_ipsec_lan_exclude_route_set("220");
		logmessage("ipsec_route", "ipsec up: policy table 220 with LAN exclusion enforced");
		_ipsec_log_policy_table("220", "ipsec_route");
#endif
	}
	else {	//down
		eval("ip", "link", "del", vif);
		_ipsec_lan_bypass_rule_del();
		if (!v6)
			_ipsec_kernel_cli_rules(wan_if, peer_net, my_ip4, 0);
		// nat
		eval("iptables", "-t", "nat", "-D", "POSTROUTING", "-o", vif, "!", "-s", my_ip4, "-j", "MASQUERADE");
		if (*lan_ifname) {
			eval("iptables", "-D", "FORWARD", "-i", lan_ifname, "-o", vif, "-j", "ACCEPT");
			eval("iptables", "-D", "FORWARD", "-i", vif, "-o", lan_ifname, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT");
		#ifdef RTCONFIG_BCMARM
			if (nvram_match("ctf_disable", "0")) {
				eval("iptables", "-t", "mangle", "-D", "FORWARD", "-i", lan_ifname, "-o", vif, "-j", "MARK", "--set-mark", "0x01/0x7");
				eval("iptables", "-t", "mangle", "-D", "FORWARD", "-i", vif, "-o", lan_ifname, "-j", "MARK", "--set-mark", "0x01/0x7");
			}
		#endif
		}
		eval("sed", "-i", "/MASQUERADE/d", FILE_PATH_IPSEC_IPTABLES_RULE);
		if (*lan_ifname) {
			snprintf(buf, sizeof(buf), "/FORWARD -i .* -o %s -j ACCEPT/d", vif);
			eval("sed", "-i", buf, FILE_PATH_IPSEC_IPTABLES_RULE);
			snprintf(buf, sizeof(buf), "/FORWARD -i %s -o .* -m state --state RELATED,ESTABLISHED -j ACCEPT/d", vif);
			eval("sed", "-i", buf, FILE_PATH_IPSEC_IPTABLES_RULE);
			snprintf(buf, sizeof(buf), "/-t mangle -.* -i %s -o %s -j MARK --set-mark 0x01\\/0x7/d", lan_ifname, vif);
			eval("sed", "-i", buf, FILE_PATH_IPSEC_IPTABLES_RULE);
			snprintf(buf, sizeof(buf), "/-t mangle -.* -i %s -o %s -j MARK --set-mark 0x01\\/0x7/d", vif, lan_ifname);
			eval("sed", "-i", buf, FILE_PATH_IPSEC_IPTABLES_RULE);
		}
#ifdef RTCONFIG_VPN_FUSION
		vpnc_idx = _get_vpnc_idx_by_prof_idx(unit);
		if (vpnc_idx) {
			snprintf(table_str, sizeof(table_str), "%d", vpnc_idx);
			_ipsec_lan_exclude_route_del(table_str);
			// Cleanup local subnet routes (try both since only one was added)
			if (my_net && *my_net) {
				logmessage("ipsec_route", "Removing local subnet route: %s table %s", my_net, table_str);
				eval("ip", "route", "del", my_net, "table", table_str);
			}
			// vpnc state
			update_vpnc_state(vpnc_idx, WAN_STATE_STOPPED, 0);
			// vpnc down
			vpnc_init();
			vpnc_down(vpnc_idx, vif);
		}
		else {
			cprintf("%s: wrong vpnc profile\n", __FUNCTION__);
		}
#else
		// server route
		if (_ipsec_valid_route_host(addr_peer))
			eval("ip", "route", "del", addr_peer, "via", wan_gateway, "dev", wan_if);
		else
			logmessage("ipsec_route", "skip server route del: invalid peer address '%s' (would hit WAN default route)", addr_peer);
		// dns
		nvram_set("ipsec_client_dns", "");
		update_resolvconf();
		_ipsec_cleanup_policy_table_vif_routes("220", vif);
		// Remove the LAN exclusion route from table 220.
		_ipsec_lan_exclude_route_del("220");
		logmessage("ipsec_route", "ipsec down: policy table 220 after LAN exclusion cleanup");
		_ipsec_log_policy_table("220", "ipsec_route");
#endif
	}
}

static void _get_my_ip_by_subnet(const char* subnet, char *ip, size_t len, int v6)
{
	char network[64] = {0};
	char line[512], address[64];
	char *p;
	FILE *fp;

	if (!ip || !len)
		return;
	ip[0] = '\0';

	strlcpy(network, subnet, sizeof(network));
	if ((p = strchr(network, '/')) != NULL) {
		*p = '\0';
	}
	if (!*network)
		return;

	fp = popen(v6 ? "ip -6 route show table local" :
		   "ip -4 route show table local", "r");
	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		if (!strstr(line, network))
			continue;
		if (v6) {
			if (sscanf(line, "%*s %63s", address) != 1)
				continue;
			trimNL(address);
			if (!*address || address[strlen(address) - 1] == ':')
				continue;
		} else {
			p = strstr(line, " src ");
			if (!p || sscanf(p + 5, "%63s", address) != 1)
				continue;
			trimNL(address);
			trimWS(address);
		}
		strlcpy(ip, address, len);
		break;
	}
	pclose(fp);
}

/* "a.b.c.d/len" -> address and dotted netmask */
static int _ipsec_prefix_mask(const char *prefix, char *addr, char *mask)
{
	char host[INET_ADDRSTRLEN];
	struct in_addr in, netmask;
	int len;
	char tail;

	if (!prefix || sscanf(prefix, "%15[0-9.]/%d%c", host, &len, &tail) != 2 ||
	    len < 0 || len > 32 || inet_pton(AF_INET, host, &in) != 1)
		return 0;
	netmask.s_addr = len ? htonl(0xffffffffU << (32 - len)) : 0;
	in.s_addr &= netmask.s_addr;
	if (!inet_ntop(AF_INET, &in, addr, INET_ADDRSTRLEN) ||
	    !inet_ntop(AF_INET, &netmask, mask, INET_ADDRSTRLEN))
		return 0;
	return 1;
}

/*
 * A flow from the local subnet that started before the tunnel was up was
 * masqueraded to the WAN address, and NAT is decided once per flow: it keeps
 * that binding, no longer matches the IPsec policy and never reaches the
 * tunnel. Long-lived UDP flows with fixed ports (BFD, for one) refresh their
 * entry for ever. Drop such source-NAT entries when the tunnel comes up so
 * the next packet creates a fresh one.
 */
static void _ipsec_flush_stale_snat(const char *my_net, const char *peer_net)
{
	char src[INET_ADDRSTRLEN], src_mask[INET_ADDRSTRLEN];
	char dst[INET_ADDRSTRLEN], dst_mask[INET_ADDRSTRLEN];
	char *argv[] = { "conntrack", "-D", "-s", src, "--mask-src", src_mask,
		"--src-nat", NULL, NULL, NULL, NULL, NULL };

	if (!_ipsec_prefix_mask(my_net, src, src_mask))
		return;
	if (_ipsec_prefix_mask(peer_net, dst, dst_mask) && strcmp(dst_mask, "0.0.0.0")) {
		argv[7] = "-d";
		argv[8] = dst;
		argv[9] = "--mask-dst";
		argv[10] = dst_mask;
	}
	_eval(argv, ">/dev/null", 0, NULL);
}

static void _ipsec_restart_local_dns(const char *peer_net)
{
#ifdef RTCONFIG_DNSCRYPT
	char *argv[] = { "service", "restart_dnscrypt", NULL };
	const char *pending = FILE_PATH_IPSEC_PRIVATE_DIR "/dnscrypt-restart";
	FILE *fp;
	pid_t pid;
	unsigned int delay;
	int lock, fd, restart;

	if (!nvram_get_int("dnscrypt_enable") || !peer_net || strcmp(peer_net, "0.0.0.0/0"))
		return;
	lock = file_lock("ipsec-dns");
	if (lock < 0)
		goto restart_dns;
	if (ipsec_private_dir(FILE_PATH_IPSEC_PRIVATE_DIR) < 0) {
		file_unlock(lock);
		goto restart_dns;
	}
	fp = ipsec_state_open(pending, 1);
	if (fp) {
		if (fclose(fp) != 0) {
			unlink(pending);
			file_unlock(lock);
			goto restart_dns;
		}
	} else if (errno != EEXIST) {
		file_unlock(lock);
		goto restart_dns;
	}
	file_unlock(lock);

	pid = fork();
	if (pid < 0)
		goto restart_dns;
	if (pid > 0)
		return;

	fd = open("/dev/null", O_RDWR);
	if (fd >= 0) {
		dup2(fd, STDIN_FILENO);
		dup2(fd, STDOUT_FILENO);
		dup2(fd, STDERR_FILENO);
		if (fd > STDERR_FILENO)
			close(fd);
	} else {
		close(STDIN_FILENO);
		close(STDOUT_FILENO);
		close(STDERR_FILENO);
	}
	delay = 2;
	while ((delay = sleep(delay)) != 0)
		;
	lock = file_lock("ipsec-dns");
	if (lock < 0)
		goto restart_worker;
	restart = unlink(pending) == 0;
	if (!restart && errno != ENOENT)
		restart = 1;
	file_unlock(lock);
	/* The tunnel comes up while rc is busy with the boot's other events
	 * (Diversion's restart_dnsmasq after the USB mount): a plain
	 * "service restart_dnscrypt" was dropped after rc's short wait ("skip
	 * the event"), and dnscrypt-proxy stayed on the path it started on.
	 * This worker is detached and holds no lock now, so it can wait. */
	if (restart && nvram_get_int("dnscrypt_enable")) {
		logmessage("ipsec_route", "full tunnel callback: restarting dnscrypt-proxy");
		notify_rc_and_wait_2min("restart_dnscrypt");
	}
	_exit(0);

restart_worker:
	if (nvram_get_int("dnscrypt_enable"))
		_eval(argv, NULL, 0, &pid);
	_exit(0);

restart_dns:
	logmessage("ipsec_route", "cannot coalesce DNSCrypt restart; restarting directly");
	_eval(argv, NULL, 0, &pid);
#endif
}

static void _ipsec_updown_net_net(int unit, int vpn_type)
{
	char *verb = safe_getenv("PLUTO_VERB");
	int v6 = strstr(verb, "v6") ? 1 : 0;
	char wan_gateway[64] = {0};
	char wan_net[32] = {0};
	int ethernet_wan = 0;
	char *wan_if = safe_getenv("PLUTO_INTERFACE");
	char *peer_net = safe_getenv("PLUTO_PEER_CLIENT");
	char *my_net = safe_getenv("PLUTO_MY_CLIENT");
	char my_srcip[64] = {0};

	if (v6) {
		snprintf(wan_gateway, sizeof(wan_gateway), "%s", ipv6_gateway_address());
	}
	else {
		ethernet_wan = _ipsec_get_wan_underlay(wan_if, wan_gateway, sizeof(wan_gateway), wan_net);
	}

	if (strstr(verb, "up")) {
		if (!v6 && vpn_type == VPN_TYPE_NET_NET_CLI)
			_ipsec_underlay_bypass_rules(unit, 1, ethernet_wan, wan_gateway, wan_net);
		_get_my_ip_by_subnet(my_net, my_srcip, sizeof(my_srcip), v6);
		cprintf("my ip: [%s]\n", my_srcip);
		if (_ipsec_valid_route_prefix(peer_net))
			eval("ip", "route", "add", peer_net, "via", wan_gateway, "dev", wan_if, "proto", "static", "src", my_srcip);
		else
			logmessage("ipsec_route", "skip peer route add: invalid peer prefix '%s'", peer_net);
		if (!v6)
			_ipsec_flush_stale_snat(my_net, peer_net);
		_ipsec_lan_exclude_route_set("220");
		logmessage("ipsec_route", "ipsec up: policy table 220 with LAN exclusion enforced");
		_ipsec_log_policy_table("220", "ipsec_route");
#ifdef RTCONFIG_OPENVPN
		if (!v6 && vpn_type == VPN_TYPE_NET_NET_CLI)
			_ipsec_director_policy_lifecycle(unit, 1, safe_getenv("PLUTO_PEER"));
#endif
		if (!v6)
			_ipsec_restart_local_dns(peer_net);
	}
	else { //down
		if (!v6 && vpn_type == VPN_TYPE_NET_NET_CLI)
			_ipsec_underlay_bypass_rules(unit, 0, ethernet_wan, wan_gateway, wan_net);
#ifdef RTCONFIG_OPENVPN
		if (!v6 && vpn_type == VPN_TYPE_NET_NET_CLI)
			_ipsec_director_policy_lifecycle(unit, 0, safe_getenv("PLUTO_PEER"));
#endif
		_ipsec_lan_exclude_route_del("220");
		logmessage("ipsec_route", "ipsec down: policy table 220 after LAN exclusion cleanup");
		_ipsec_log_policy_table("220", "ipsec_route");
		if (_ipsec_valid_route_prefix(peer_net))
			eval("ip", "route", "del", peer_net);
		else
			logmessage("ipsec_route", "skip peer route del: invalid peer prefix '%s' (would hit WAN default route)", peer_net);
		if (!v6)
			_ipsec_restart_local_dns(peer_net);
	}
}

int ipsec_updown_main(int argc, char *argv[])
{
	int unit = 0;
	int vpn_type = 0;

	if (argv[1])
		unit = atoi(argv[1]);
	else {
		cprintf("Unknown vpn profile unit\n");
		return -1;
	}

	if (argv[2])
		vpn_type = atoi(argv[2]);
	else {
		cprintf("Unknown vpn type\n");
		return -1;
	}

#ifdef RTCONFIG_OPENVPN
	pre_ipsec_prof_set();
#endif

	if (vpn_type == VPN_TYPE_HOST_NET_CLI) {
		_ipsec_updown_host_net_cli(unit);
	}
	else {
		_ipsec_updown_net_net(unit, vpn_type);
	}

	return 0;
}

void rc_ipsec_ctrl(int prof_type, int prof_idx, int enable)
{
	char prof_nv[32] = {0};
	char buf[1024] = {0};
	char *p;
	int cnt = 0;
	char en = (enable) ? '1' : '0';
	char prof_name[64] = {0}, *prof_start = NULL;

	if (prof_type == PROF_CLI)
		snprintf(prof_nv, sizeof(prof_nv), "ipsec_profile_client_%d", prof_idx);
	else if (prof_type == PROF_SVR)
		snprintf(prof_nv, sizeof(prof_nv), "ipsec_profile_%d", prof_idx);
	else
		return;
	strlcpy(buf, nvram_safe_get(prof_nv), sizeof(buf));
	p = buf;
	while ((p = strchr(p+1, '>')) != NULL) {
		cnt++;
		if (enable == 0) {
			if (cnt == 1) {
				prof_start = p + 1;
				continue;
			}
			else if (cnt == 2) {
				if ((p - prof_start) < sizeof(prof_name)) {
					strncpy(prof_name, prof_start, (size_t)(p - prof_start));
					// cprintf("profile name: %s\n", prof_name);
					eval("ipsec", "down", prof_name);
				}
			}
		}
		if (cnt == 37) {
			if (*(p+1) != en) {
				*(p+1) = en;
				nvram_set(prof_nv, buf);
				rc_ipsec_set(IPSEC_SET, PROF_CLI);
				break;
			}
		}
	}
}
