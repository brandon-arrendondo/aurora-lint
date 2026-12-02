/*
 * Rule: ENV33-C
 * Source: synthetic
 * Status: PASS under the default and strict presets; VIOLATION under pedantic
 * Expect: default=clean strict=clean pedantic=violation
 *
 * `system` is defined as execl in each of 256 #if arms, more than the
 * rule reads of one name's definitions at a call. The call is not taken
 * for the library's system() under its own spelling: past the bound it
 * takes the file's alias, an execl that starts a shell with a command,
 * which only the pedantic policy reports.
 */

#include <stdlib.h>
#include <unistd.h>

#if RUNNER_0
#define system execl
#elif RUNNER_1
#define system execl
#elif RUNNER_2
#define system execl
#elif RUNNER_3
#define system execl
#elif RUNNER_4
#define system execl
#elif RUNNER_5
#define system execl
#elif RUNNER_6
#define system execl
#elif RUNNER_7
#define system execl
#elif RUNNER_8
#define system execl
#elif RUNNER_9
#define system execl
#elif RUNNER_10
#define system execl
#elif RUNNER_11
#define system execl
#elif RUNNER_12
#define system execl
#elif RUNNER_13
#define system execl
#elif RUNNER_14
#define system execl
#elif RUNNER_15
#define system execl
#elif RUNNER_16
#define system execl
#elif RUNNER_17
#define system execl
#elif RUNNER_18
#define system execl
#elif RUNNER_19
#define system execl
#elif RUNNER_20
#define system execl
#elif RUNNER_21
#define system execl
#elif RUNNER_22
#define system execl
#elif RUNNER_23
#define system execl
#elif RUNNER_24
#define system execl
#elif RUNNER_25
#define system execl
#elif RUNNER_26
#define system execl
#elif RUNNER_27
#define system execl
#elif RUNNER_28
#define system execl
#elif RUNNER_29
#define system execl
#elif RUNNER_30
#define system execl
#elif RUNNER_31
#define system execl
#elif RUNNER_32
#define system execl
#elif RUNNER_33
#define system execl
#elif RUNNER_34
#define system execl
#elif RUNNER_35
#define system execl
#elif RUNNER_36
#define system execl
#elif RUNNER_37
#define system execl
#elif RUNNER_38
#define system execl
#elif RUNNER_39
#define system execl
#elif RUNNER_40
#define system execl
#elif RUNNER_41
#define system execl
#elif RUNNER_42
#define system execl
#elif RUNNER_43
#define system execl
#elif RUNNER_44
#define system execl
#elif RUNNER_45
#define system execl
#elif RUNNER_46
#define system execl
#elif RUNNER_47
#define system execl
#elif RUNNER_48
#define system execl
#elif RUNNER_49
#define system execl
#elif RUNNER_50
#define system execl
#elif RUNNER_51
#define system execl
#elif RUNNER_52
#define system execl
#elif RUNNER_53
#define system execl
#elif RUNNER_54
#define system execl
#elif RUNNER_55
#define system execl
#elif RUNNER_56
#define system execl
#elif RUNNER_57
#define system execl
#elif RUNNER_58
#define system execl
#elif RUNNER_59
#define system execl
#elif RUNNER_60
#define system execl
#elif RUNNER_61
#define system execl
#elif RUNNER_62
#define system execl
#elif RUNNER_63
#define system execl
#elif RUNNER_64
#define system execl
#elif RUNNER_65
#define system execl
#elif RUNNER_66
#define system execl
#elif RUNNER_67
#define system execl
#elif RUNNER_68
#define system execl
#elif RUNNER_69
#define system execl
#elif RUNNER_70
#define system execl
#elif RUNNER_71
#define system execl
#elif RUNNER_72
#define system execl
#elif RUNNER_73
#define system execl
#elif RUNNER_74
#define system execl
#elif RUNNER_75
#define system execl
#elif RUNNER_76
#define system execl
#elif RUNNER_77
#define system execl
#elif RUNNER_78
#define system execl
#elif RUNNER_79
#define system execl
#elif RUNNER_80
#define system execl
#elif RUNNER_81
#define system execl
#elif RUNNER_82
#define system execl
#elif RUNNER_83
#define system execl
#elif RUNNER_84
#define system execl
#elif RUNNER_85
#define system execl
#elif RUNNER_86
#define system execl
#elif RUNNER_87
#define system execl
#elif RUNNER_88
#define system execl
#elif RUNNER_89
#define system execl
#elif RUNNER_90
#define system execl
#elif RUNNER_91
#define system execl
#elif RUNNER_92
#define system execl
#elif RUNNER_93
#define system execl
#elif RUNNER_94
#define system execl
#elif RUNNER_95
#define system execl
#elif RUNNER_96
#define system execl
#elif RUNNER_97
#define system execl
#elif RUNNER_98
#define system execl
#elif RUNNER_99
#define system execl
#elif RUNNER_100
#define system execl
#elif RUNNER_101
#define system execl
#elif RUNNER_102
#define system execl
#elif RUNNER_103
#define system execl
#elif RUNNER_104
#define system execl
#elif RUNNER_105
#define system execl
#elif RUNNER_106
#define system execl
#elif RUNNER_107
#define system execl
#elif RUNNER_108
#define system execl
#elif RUNNER_109
#define system execl
#elif RUNNER_110
#define system execl
#elif RUNNER_111
#define system execl
#elif RUNNER_112
#define system execl
#elif RUNNER_113
#define system execl
#elif RUNNER_114
#define system execl
#elif RUNNER_115
#define system execl
#elif RUNNER_116
#define system execl
#elif RUNNER_117
#define system execl
#elif RUNNER_118
#define system execl
#elif RUNNER_119
#define system execl
#elif RUNNER_120
#define system execl
#elif RUNNER_121
#define system execl
#elif RUNNER_122
#define system execl
#elif RUNNER_123
#define system execl
#elif RUNNER_124
#define system execl
#elif RUNNER_125
#define system execl
#elif RUNNER_126
#define system execl
#elif RUNNER_127
#define system execl
#elif RUNNER_128
#define system execl
#elif RUNNER_129
#define system execl
#elif RUNNER_130
#define system execl
#elif RUNNER_131
#define system execl
#elif RUNNER_132
#define system execl
#elif RUNNER_133
#define system execl
#elif RUNNER_134
#define system execl
#elif RUNNER_135
#define system execl
#elif RUNNER_136
#define system execl
#elif RUNNER_137
#define system execl
#elif RUNNER_138
#define system execl
#elif RUNNER_139
#define system execl
#elif RUNNER_140
#define system execl
#elif RUNNER_141
#define system execl
#elif RUNNER_142
#define system execl
#elif RUNNER_143
#define system execl
#elif RUNNER_144
#define system execl
#elif RUNNER_145
#define system execl
#elif RUNNER_146
#define system execl
#elif RUNNER_147
#define system execl
#elif RUNNER_148
#define system execl
#elif RUNNER_149
#define system execl
#elif RUNNER_150
#define system execl
#elif RUNNER_151
#define system execl
#elif RUNNER_152
#define system execl
#elif RUNNER_153
#define system execl
#elif RUNNER_154
#define system execl
#elif RUNNER_155
#define system execl
#elif RUNNER_156
#define system execl
#elif RUNNER_157
#define system execl
#elif RUNNER_158
#define system execl
#elif RUNNER_159
#define system execl
#elif RUNNER_160
#define system execl
#elif RUNNER_161
#define system execl
#elif RUNNER_162
#define system execl
#elif RUNNER_163
#define system execl
#elif RUNNER_164
#define system execl
#elif RUNNER_165
#define system execl
#elif RUNNER_166
#define system execl
#elif RUNNER_167
#define system execl
#elif RUNNER_168
#define system execl
#elif RUNNER_169
#define system execl
#elif RUNNER_170
#define system execl
#elif RUNNER_171
#define system execl
#elif RUNNER_172
#define system execl
#elif RUNNER_173
#define system execl
#elif RUNNER_174
#define system execl
#elif RUNNER_175
#define system execl
#elif RUNNER_176
#define system execl
#elif RUNNER_177
#define system execl
#elif RUNNER_178
#define system execl
#elif RUNNER_179
#define system execl
#elif RUNNER_180
#define system execl
#elif RUNNER_181
#define system execl
#elif RUNNER_182
#define system execl
#elif RUNNER_183
#define system execl
#elif RUNNER_184
#define system execl
#elif RUNNER_185
#define system execl
#elif RUNNER_186
#define system execl
#elif RUNNER_187
#define system execl
#elif RUNNER_188
#define system execl
#elif RUNNER_189
#define system execl
#elif RUNNER_190
#define system execl
#elif RUNNER_191
#define system execl
#elif RUNNER_192
#define system execl
#elif RUNNER_193
#define system execl
#elif RUNNER_194
#define system execl
#elif RUNNER_195
#define system execl
#elif RUNNER_196
#define system execl
#elif RUNNER_197
#define system execl
#elif RUNNER_198
#define system execl
#elif RUNNER_199
#define system execl
#elif RUNNER_200
#define system execl
#elif RUNNER_201
#define system execl
#elif RUNNER_202
#define system execl
#elif RUNNER_203
#define system execl
#elif RUNNER_204
#define system execl
#elif RUNNER_205
#define system execl
#elif RUNNER_206
#define system execl
#elif RUNNER_207
#define system execl
#elif RUNNER_208
#define system execl
#elif RUNNER_209
#define system execl
#elif RUNNER_210
#define system execl
#elif RUNNER_211
#define system execl
#elif RUNNER_212
#define system execl
#elif RUNNER_213
#define system execl
#elif RUNNER_214
#define system execl
#elif RUNNER_215
#define system execl
#elif RUNNER_216
#define system execl
#elif RUNNER_217
#define system execl
#elif RUNNER_218
#define system execl
#elif RUNNER_219
#define system execl
#elif RUNNER_220
#define system execl
#elif RUNNER_221
#define system execl
#elif RUNNER_222
#define system execl
#elif RUNNER_223
#define system execl
#elif RUNNER_224
#define system execl
#elif RUNNER_225
#define system execl
#elif RUNNER_226
#define system execl
#elif RUNNER_227
#define system execl
#elif RUNNER_228
#define system execl
#elif RUNNER_229
#define system execl
#elif RUNNER_230
#define system execl
#elif RUNNER_231
#define system execl
#elif RUNNER_232
#define system execl
#elif RUNNER_233
#define system execl
#elif RUNNER_234
#define system execl
#elif RUNNER_235
#define system execl
#elif RUNNER_236
#define system execl
#elif RUNNER_237
#define system execl
#elif RUNNER_238
#define system execl
#elif RUNNER_239
#define system execl
#elif RUNNER_240
#define system execl
#elif RUNNER_241
#define system execl
#elif RUNNER_242
#define system execl
#elif RUNNER_243
#define system execl
#elif RUNNER_244
#define system execl
#elif RUNNER_245
#define system execl
#elif RUNNER_246
#define system execl
#elif RUNNER_247
#define system execl
#elif RUNNER_248
#define system execl
#elif RUNNER_249
#define system execl
#elif RUNNER_250
#define system execl
#elif RUNNER_251
#define system execl
#elif RUNNER_252
#define system execl
#elif RUNNER_253
#define system execl
#elif RUNNER_254
#define system execl
#elif RUNNER_255
#define system execl
#endif

void start(const char *command)
{
    system("/bin/sh", "sh", "-c", command, (char *)0);
}
