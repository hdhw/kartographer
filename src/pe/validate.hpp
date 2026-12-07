#pragma once
// PE validation: the rules that decide whether an image is a mappable kernel
// driver. Structural parsing (pe/image.hpp) already proved the file is not
// truncated; this layer proves it *means* what it claims to mean.
//
// Nothing here reads kernel memory or touches a driver: it exists so that
// garbage input is rejected with an explanation before anything privileged
// happens.

#include <string>
#include <vector>

#include "pe/image.hpp"

namespace karto::pe {

struct ValidationResult {
    bool accepted = false;
    std::string rejection;                  // filled when accepted == false
    std::vector<std::string> warnings;      // non fatal observations
};

// Validates a structurally parsed image. Never throws, never dereferences an
// address outside the image, and owns no resources.
ValidationResult validate_kernel_image(const Image& image);

// True when Characteristics carries IMAGE_FILE_DLL. Most real driver images
// ship 0x0022 without it, so this is reported as a warning, not an error.
bool image_declares_dll(const Image& image);

} // namespace karto::pe