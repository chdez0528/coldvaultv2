/* Settings for mlkem-native: ML-KEM-768 (FIPS 203), and only the half this device
 * needs. The app makes a key, the device locks a secret to it. */
#ifndef CV_MLKEM_H
#define CV_MLKEM_H
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX cv_mlkem
#define MLK_CONFIG_NO_KEYPAIR_API
#define MLK_CONFIG_NO_DECAPS_API
#define MLK_CONFIG_NO_RANDOMIZED_API         /* the random bytes come from cv_platform_random */
#endif
