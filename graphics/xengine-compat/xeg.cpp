// SPDX-License-Identifier: MIT
// Generic GPUs expose no Huawei-specific extensions. Keep the public ABI so
// clients can query capabilities before selecting their ordinary rendering path.
#include <xengine/xeg_vulkan_extension.h>
#include <xengine/xeg_vulkan_adaptive_vrs.h>
#include <xengine/xeg_vulkan_spatial_upscale.h>
#include <xengine/xeg_vulkan_temporal_upscale.h>
#include <xengine/xeg_vulkan_neural_upscale.h>
#include <xengine/xeg_vulkan_rtgi.h>
#include <xengine/xeg_vulkan_rt_reflection.h>
#include <xengine/xeg_vulkan_rt_visible_mask.h>
#include <xengine/xeg_vulkan_hps.h>
#include <xengine/xeg_gles_extension.h>
#include <xengine/xeg_gles_adaptive_vrs.h>
#include <xengine/xeg_gles_spatial_upscale.h>
#include <xengine/xeg_gles_temporal_upscale.h>
#include <xengine/xeg_gles_neural_upscale.h>
#include <xengine/xeg_control_display_separation.h>

VkResult HMS_XEG_EnumerateDeviceExtensionProperties(VkPhysicalDevice dev, uint32_t *count,
                                                   XEG_ExtensionProperties *props) {
    if (!count || !dev)
        return VK_ERROR_INITIALIZATION_FAILED;
    *count = 0;
    return VK_SUCCESS;
}
const GLubyte *HMS_XEG_GetString(GLenum name) {
    return name == XEG_EXTENSIONS ? (const GLubyte *)"" : 0;
}

#define FEATURE(name, config)                                                         \
    VkResult HMS_XEG_Create##name(VkDevice dev, config *info, XEG_##name *out) {       \
        if (out) *out = 0;                                                            \
        return VK_ERROR_FEATURE_NOT_PRESENT;                                          \
    }                                                                                 \
    void HMS_XEG_Destroy##name(XEG_##name handle) {}
FEATURE(SpatialUpscale, const XEG_SpatialUpscaleCreateInfo)
FEATURE(TemporalUpscale, XEG_TemporalUpscaleCreateInfo)
FEATURE(AdaptiveVRS, XEG_AdaptiveVRSCreateInfo)
FEATURE(NeuralUpscale, const XEG_NeuralUpscaleCreateInfo)
FEATURE(RTGI, const void)
FEATURE(RTReflection, const void)
FEATURE(RTVisibleMask, const void)
FEATURE(HPS, const XEG_HPSCreateInfo)

#define COMMAND(op, name, desc)                                                        \
    VkResult HMS_XEG_Cmd##op##name(VkCommandBuffer cb, XEG_##name handle, desc *d) {   \
        return VK_ERROR_FEATURE_NOT_PRESENT;                                           \
    }
COMMAND(Render, NeuralUpscale, const XEG_NeuralUpscaleDescription)
COMMAND(Render, RTGI, const void)
COMMAND(Render, RTReflection, const void)
COMMAND(Render, RTVisibleMask, const void)
COMMAND(RadixSort, HPS, const XEG_HPSRadixSortDescription)
VkResult HMS_XEG_CmdSetSynchronization(VkCommandBuffer cb, const void *handle) {
    return VK_ERROR_FEATURE_NOT_PRESENT;
}

// These void operations have no error result. No supported feature or valid
// feature handle exists, so do not touch the caller's command buffer or texture.
void HMS_XEG_CmdRenderSpatialUpscale(VkCommandBuffer cb, XEG_SpatialUpscale h,
                                     XEG_SpatialUpscaleDescription *d) {}
void HMS_XEG_CmdRenderTemporalUpscale(VkCommandBuffer cb, XEG_TemporalUpscale h,
                                      XEG_TemporalUpscaleDescription *d) {}
void HMS_XEG_CmdDispatchAdaptiveVRS(VkCommandBuffer cb, XEG_AdaptiveVRS h,
                                    XEG_AdaptiveVRSDescription *d) {}
void HMS_XEG_AdaptiveVRSParameter(GLenum n, GLvoid *v) {}
void HMS_XEG_ApplyAdaptiveVRS(GLuint i) {}
void HMS_XEG_DispatchAdaptiveVRS(GLfloat *m, GLuint color, GLuint depth, GLuint image) {}
void HMS_XEG_SpatialUpscaleParameter(GLenum n, GLvoid *v) {}
void HMS_XEG_RenderSpatialUpscale(GLuint i) {}
void HMS_XEG_TemporalUpscaleParameter(GLenum n, const GLvoid *v) {}
void HMS_XEG_RenderTemporalUpscale(GLuint i, GLuint d, GLuint mv, GLuint mask, GLfloat x, GLfloat y) {}
void HMS_XEG_NeuralUpscaleParameter(GLenum n, GLvoid *v) {}
void HMS_XEG_RenderNeuralUpscale(GLuint i) {}
bool HMS_XEG_SetControlDisplaySeparationStatusListener(
    PFN_HMS_XEG_ControlDisplaySeparationStatusCallback cb) { return false; }
void HMS_XEG_RemoveControlDisplaySeparationStatusListener(void) {}
bool HMS_XEG_SetControlDisplaySeparationActive(bool active) { return false; }
