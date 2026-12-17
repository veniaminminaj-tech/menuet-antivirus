cmake_minimum_required(VERSION 3.21)
project(KlewiAntivirus LANGUAGES CXX RC)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets)

qt_standard_project_setup()
qt_add_executable(KlewiAntivirus main.cpp resources.qrc app.rc)
target_link_libraries(KlewiAntivirus PRIVATE Qt6::Widgets psapi)
