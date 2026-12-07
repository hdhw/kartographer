// Entry point.
//
// wmain so that every path handed to the process (including drag-and-drop
// arguments containing spaces and non-ASCII characters) stays wide.

#include "app/application.hpp"

#include <windows.h>

int wmain(int argc, wchar_t* argv[]) {
    return static_cast<int>(karto::app::run(argc, argv));
}