###############################################################################
# Compiler configuration
###############################################################################
# The C compiler to use
CC := gcc

# Default build and linker flags
CFLAGS_RELEASE := -Wall -Wextra -Werror -std=c17 -O2 -Iinclude
LDFLAGS_RELEASE :=

# Debug flags (used for valgrind / debugging)
CFLAGS_DEBUG := -Wall -Wextra -Werror -std=c17 -g -O0 -Iinclude
LDFLAGS_DEBUG := -g


###############################################################################
# Project structure
###############################################################################
# Directory containing source files
SRC_DIR := src

# Directory where compiled files (.o and .d) will be stored
BUILD_DIR := build

# Name of final executable
RELEASE_TARGET := normalMode
DEBUG_TARGET := debugMode


###############################################################################
# Source file discovery
###############################################################################
# Automatically find all .c files inside src/
# Then manually add Test.c (since it is in the root directory)
SRC := $(wildcard $(SRC_DIR)/*.c) Test.c


###############################################################################
# Object file generation
###############################################################################
# Convert each .c file into a corresponding .o file inside build/
#
# Example:
#   src/sha256.c   -> build/src/sha256.o
#   Test.c         -> build/Test.o
#
OBJ := $(SRC:%.c=$(BUILD_DIR)/%.o)

# Dependency files (.d) will match object files
#
# Example:
#   build/src/sha256.o -> build/src/sha256.d
#
DEP := $(OBJ:.o=.d)


###############################################################################
# Targets
###############################################################################
# Running "make" will build the final executable
all: release

release: CFLAGS := $(CFLAGS_RELEASE)
release: $(RELEASE_TARGET)

debug: CFLAGS := $(CFLAGS_DEBUG)
debug: $(DEBUG_TARGET)

# Runs the program through valgrind.
# Automatically builds in debug mode first.
memcheck: debug
	valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes --verbose ./$(DEBUG_TARGET)


# <---------------------------- Linking step --------------------------------->

# The executable depends on all object files
# $@ = target name (sha256_test)
# $^ = all dependencies (all object files)
$(RELEASE_TARGET): $(OBJ)
	$(CC) $^ -o $@ $(LDFLAGS_RELEASE)

$(DEBUG_TARGET): $(OBJ)
	$(CC) $^ -o $@ $(LDFLAGS_DEBUG)


# <-------------------------- Compilation rules ------------------------------>
# This rule says: Any file build/whatever.o depends on whatever.c
$(BUILD_DIR)/%.o: %.c
# Create the directory for the object file if it doesn't exist
	@mkdir -p $(dir $@)
# Compile the source file into an object file
# -MMD -MP tells gcc to ALSO generate a dependency file (.d) in the same directory as the object file.
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@


# <----------------------- Dependency inclusion ------------------------------>
# Include automatically generated dependency files.
# The "-" means "don't error if they don't exist yet".
#
# These .d files tell make which headers each .c file depends on.
-include $(DEP)


###############################################################################
# Cleaning rules
###############################################################################

# Remove build directory and executable
purge:
	rm -rf $(BUILD_DIR) $(RELEASE_TARGET) $(DEBUG_TARGET)

# Prevent make from confusing these with real files
.PHONY: all purge memcheck release debug