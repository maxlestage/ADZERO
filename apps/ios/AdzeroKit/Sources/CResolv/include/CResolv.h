#ifndef ADZERO_CRESOLV_H
#define ADZERO_CRESOLV_H

/// Les résolveurs DNS du système, en adresses numériques : jusqu'à `max`
/// chaînes de `width` octets écrites dans `out`. Renvoie leur nombre, ou -1.
int adzero_system_resolvers(char *out, int max, int width);

#endif
