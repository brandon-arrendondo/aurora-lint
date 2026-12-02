/*
 * Rule: ENV33-C
 * Source: synthetic
 * Status: PASS under every preset
 * Expect: default=clean strict=clean pedantic=clean
 *
 * `run` is defined as execl in 256 #ifdef arms, more than the rule reads
 * of one name's definitions at a call, and all of them sit in the #if arm
 * the call's #else never compiles. No build of the call has `run` as
 * execl, so the shell exec it would spell is not there. Past the bound the
 * call is not read as an exec alias, which can only miss a finding.
 */

#include <stdlib.h>
#include <unistd.h>

#if USE_ALTERNATIVE_RUNNERS
#ifdef RUNNER_0
#define run execl
#endif
#ifdef RUNNER_1
#define run execl
#endif
#ifdef RUNNER_2
#define run execl
#endif
#ifdef RUNNER_3
#define run execl
#endif
#ifdef RUNNER_4
#define run execl
#endif
#ifdef RUNNER_5
#define run execl
#endif
#ifdef RUNNER_6
#define run execl
#endif
#ifdef RUNNER_7
#define run execl
#endif
#ifdef RUNNER_8
#define run execl
#endif
#ifdef RUNNER_9
#define run execl
#endif
#ifdef RUNNER_10
#define run execl
#endif
#ifdef RUNNER_11
#define run execl
#endif
#ifdef RUNNER_12
#define run execl
#endif
#ifdef RUNNER_13
#define run execl
#endif
#ifdef RUNNER_14
#define run execl
#endif
#ifdef RUNNER_15
#define run execl
#endif
#ifdef RUNNER_16
#define run execl
#endif
#ifdef RUNNER_17
#define run execl
#endif
#ifdef RUNNER_18
#define run execl
#endif
#ifdef RUNNER_19
#define run execl
#endif
#ifdef RUNNER_20
#define run execl
#endif
#ifdef RUNNER_21
#define run execl
#endif
#ifdef RUNNER_22
#define run execl
#endif
#ifdef RUNNER_23
#define run execl
#endif
#ifdef RUNNER_24
#define run execl
#endif
#ifdef RUNNER_25
#define run execl
#endif
#ifdef RUNNER_26
#define run execl
#endif
#ifdef RUNNER_27
#define run execl
#endif
#ifdef RUNNER_28
#define run execl
#endif
#ifdef RUNNER_29
#define run execl
#endif
#ifdef RUNNER_30
#define run execl
#endif
#ifdef RUNNER_31
#define run execl
#endif
#ifdef RUNNER_32
#define run execl
#endif
#ifdef RUNNER_33
#define run execl
#endif
#ifdef RUNNER_34
#define run execl
#endif
#ifdef RUNNER_35
#define run execl
#endif
#ifdef RUNNER_36
#define run execl
#endif
#ifdef RUNNER_37
#define run execl
#endif
#ifdef RUNNER_38
#define run execl
#endif
#ifdef RUNNER_39
#define run execl
#endif
#ifdef RUNNER_40
#define run execl
#endif
#ifdef RUNNER_41
#define run execl
#endif
#ifdef RUNNER_42
#define run execl
#endif
#ifdef RUNNER_43
#define run execl
#endif
#ifdef RUNNER_44
#define run execl
#endif
#ifdef RUNNER_45
#define run execl
#endif
#ifdef RUNNER_46
#define run execl
#endif
#ifdef RUNNER_47
#define run execl
#endif
#ifdef RUNNER_48
#define run execl
#endif
#ifdef RUNNER_49
#define run execl
#endif
#ifdef RUNNER_50
#define run execl
#endif
#ifdef RUNNER_51
#define run execl
#endif
#ifdef RUNNER_52
#define run execl
#endif
#ifdef RUNNER_53
#define run execl
#endif
#ifdef RUNNER_54
#define run execl
#endif
#ifdef RUNNER_55
#define run execl
#endif
#ifdef RUNNER_56
#define run execl
#endif
#ifdef RUNNER_57
#define run execl
#endif
#ifdef RUNNER_58
#define run execl
#endif
#ifdef RUNNER_59
#define run execl
#endif
#ifdef RUNNER_60
#define run execl
#endif
#ifdef RUNNER_61
#define run execl
#endif
#ifdef RUNNER_62
#define run execl
#endif
#ifdef RUNNER_63
#define run execl
#endif
#ifdef RUNNER_64
#define run execl
#endif
#ifdef RUNNER_65
#define run execl
#endif
#ifdef RUNNER_66
#define run execl
#endif
#ifdef RUNNER_67
#define run execl
#endif
#ifdef RUNNER_68
#define run execl
#endif
#ifdef RUNNER_69
#define run execl
#endif
#ifdef RUNNER_70
#define run execl
#endif
#ifdef RUNNER_71
#define run execl
#endif
#ifdef RUNNER_72
#define run execl
#endif
#ifdef RUNNER_73
#define run execl
#endif
#ifdef RUNNER_74
#define run execl
#endif
#ifdef RUNNER_75
#define run execl
#endif
#ifdef RUNNER_76
#define run execl
#endif
#ifdef RUNNER_77
#define run execl
#endif
#ifdef RUNNER_78
#define run execl
#endif
#ifdef RUNNER_79
#define run execl
#endif
#ifdef RUNNER_80
#define run execl
#endif
#ifdef RUNNER_81
#define run execl
#endif
#ifdef RUNNER_82
#define run execl
#endif
#ifdef RUNNER_83
#define run execl
#endif
#ifdef RUNNER_84
#define run execl
#endif
#ifdef RUNNER_85
#define run execl
#endif
#ifdef RUNNER_86
#define run execl
#endif
#ifdef RUNNER_87
#define run execl
#endif
#ifdef RUNNER_88
#define run execl
#endif
#ifdef RUNNER_89
#define run execl
#endif
#ifdef RUNNER_90
#define run execl
#endif
#ifdef RUNNER_91
#define run execl
#endif
#ifdef RUNNER_92
#define run execl
#endif
#ifdef RUNNER_93
#define run execl
#endif
#ifdef RUNNER_94
#define run execl
#endif
#ifdef RUNNER_95
#define run execl
#endif
#ifdef RUNNER_96
#define run execl
#endif
#ifdef RUNNER_97
#define run execl
#endif
#ifdef RUNNER_98
#define run execl
#endif
#ifdef RUNNER_99
#define run execl
#endif
#ifdef RUNNER_100
#define run execl
#endif
#ifdef RUNNER_101
#define run execl
#endif
#ifdef RUNNER_102
#define run execl
#endif
#ifdef RUNNER_103
#define run execl
#endif
#ifdef RUNNER_104
#define run execl
#endif
#ifdef RUNNER_105
#define run execl
#endif
#ifdef RUNNER_106
#define run execl
#endif
#ifdef RUNNER_107
#define run execl
#endif
#ifdef RUNNER_108
#define run execl
#endif
#ifdef RUNNER_109
#define run execl
#endif
#ifdef RUNNER_110
#define run execl
#endif
#ifdef RUNNER_111
#define run execl
#endif
#ifdef RUNNER_112
#define run execl
#endif
#ifdef RUNNER_113
#define run execl
#endif
#ifdef RUNNER_114
#define run execl
#endif
#ifdef RUNNER_115
#define run execl
#endif
#ifdef RUNNER_116
#define run execl
#endif
#ifdef RUNNER_117
#define run execl
#endif
#ifdef RUNNER_118
#define run execl
#endif
#ifdef RUNNER_119
#define run execl
#endif
#ifdef RUNNER_120
#define run execl
#endif
#ifdef RUNNER_121
#define run execl
#endif
#ifdef RUNNER_122
#define run execl
#endif
#ifdef RUNNER_123
#define run execl
#endif
#ifdef RUNNER_124
#define run execl
#endif
#ifdef RUNNER_125
#define run execl
#endif
#ifdef RUNNER_126
#define run execl
#endif
#ifdef RUNNER_127
#define run execl
#endif
#ifdef RUNNER_128
#define run execl
#endif
#ifdef RUNNER_129
#define run execl
#endif
#ifdef RUNNER_130
#define run execl
#endif
#ifdef RUNNER_131
#define run execl
#endif
#ifdef RUNNER_132
#define run execl
#endif
#ifdef RUNNER_133
#define run execl
#endif
#ifdef RUNNER_134
#define run execl
#endif
#ifdef RUNNER_135
#define run execl
#endif
#ifdef RUNNER_136
#define run execl
#endif
#ifdef RUNNER_137
#define run execl
#endif
#ifdef RUNNER_138
#define run execl
#endif
#ifdef RUNNER_139
#define run execl
#endif
#ifdef RUNNER_140
#define run execl
#endif
#ifdef RUNNER_141
#define run execl
#endif
#ifdef RUNNER_142
#define run execl
#endif
#ifdef RUNNER_143
#define run execl
#endif
#ifdef RUNNER_144
#define run execl
#endif
#ifdef RUNNER_145
#define run execl
#endif
#ifdef RUNNER_146
#define run execl
#endif
#ifdef RUNNER_147
#define run execl
#endif
#ifdef RUNNER_148
#define run execl
#endif
#ifdef RUNNER_149
#define run execl
#endif
#ifdef RUNNER_150
#define run execl
#endif
#ifdef RUNNER_151
#define run execl
#endif
#ifdef RUNNER_152
#define run execl
#endif
#ifdef RUNNER_153
#define run execl
#endif
#ifdef RUNNER_154
#define run execl
#endif
#ifdef RUNNER_155
#define run execl
#endif
#ifdef RUNNER_156
#define run execl
#endif
#ifdef RUNNER_157
#define run execl
#endif
#ifdef RUNNER_158
#define run execl
#endif
#ifdef RUNNER_159
#define run execl
#endif
#ifdef RUNNER_160
#define run execl
#endif
#ifdef RUNNER_161
#define run execl
#endif
#ifdef RUNNER_162
#define run execl
#endif
#ifdef RUNNER_163
#define run execl
#endif
#ifdef RUNNER_164
#define run execl
#endif
#ifdef RUNNER_165
#define run execl
#endif
#ifdef RUNNER_166
#define run execl
#endif
#ifdef RUNNER_167
#define run execl
#endif
#ifdef RUNNER_168
#define run execl
#endif
#ifdef RUNNER_169
#define run execl
#endif
#ifdef RUNNER_170
#define run execl
#endif
#ifdef RUNNER_171
#define run execl
#endif
#ifdef RUNNER_172
#define run execl
#endif
#ifdef RUNNER_173
#define run execl
#endif
#ifdef RUNNER_174
#define run execl
#endif
#ifdef RUNNER_175
#define run execl
#endif
#ifdef RUNNER_176
#define run execl
#endif
#ifdef RUNNER_177
#define run execl
#endif
#ifdef RUNNER_178
#define run execl
#endif
#ifdef RUNNER_179
#define run execl
#endif
#ifdef RUNNER_180
#define run execl
#endif
#ifdef RUNNER_181
#define run execl
#endif
#ifdef RUNNER_182
#define run execl
#endif
#ifdef RUNNER_183
#define run execl
#endif
#ifdef RUNNER_184
#define run execl
#endif
#ifdef RUNNER_185
#define run execl
#endif
#ifdef RUNNER_186
#define run execl
#endif
#ifdef RUNNER_187
#define run execl
#endif
#ifdef RUNNER_188
#define run execl
#endif
#ifdef RUNNER_189
#define run execl
#endif
#ifdef RUNNER_190
#define run execl
#endif
#ifdef RUNNER_191
#define run execl
#endif
#ifdef RUNNER_192
#define run execl
#endif
#ifdef RUNNER_193
#define run execl
#endif
#ifdef RUNNER_194
#define run execl
#endif
#ifdef RUNNER_195
#define run execl
#endif
#ifdef RUNNER_196
#define run execl
#endif
#ifdef RUNNER_197
#define run execl
#endif
#ifdef RUNNER_198
#define run execl
#endif
#ifdef RUNNER_199
#define run execl
#endif
#ifdef RUNNER_200
#define run execl
#endif
#ifdef RUNNER_201
#define run execl
#endif
#ifdef RUNNER_202
#define run execl
#endif
#ifdef RUNNER_203
#define run execl
#endif
#ifdef RUNNER_204
#define run execl
#endif
#ifdef RUNNER_205
#define run execl
#endif
#ifdef RUNNER_206
#define run execl
#endif
#ifdef RUNNER_207
#define run execl
#endif
#ifdef RUNNER_208
#define run execl
#endif
#ifdef RUNNER_209
#define run execl
#endif
#ifdef RUNNER_210
#define run execl
#endif
#ifdef RUNNER_211
#define run execl
#endif
#ifdef RUNNER_212
#define run execl
#endif
#ifdef RUNNER_213
#define run execl
#endif
#ifdef RUNNER_214
#define run execl
#endif
#ifdef RUNNER_215
#define run execl
#endif
#ifdef RUNNER_216
#define run execl
#endif
#ifdef RUNNER_217
#define run execl
#endif
#ifdef RUNNER_218
#define run execl
#endif
#ifdef RUNNER_219
#define run execl
#endif
#ifdef RUNNER_220
#define run execl
#endif
#ifdef RUNNER_221
#define run execl
#endif
#ifdef RUNNER_222
#define run execl
#endif
#ifdef RUNNER_223
#define run execl
#endif
#ifdef RUNNER_224
#define run execl
#endif
#ifdef RUNNER_225
#define run execl
#endif
#ifdef RUNNER_226
#define run execl
#endif
#ifdef RUNNER_227
#define run execl
#endif
#ifdef RUNNER_228
#define run execl
#endif
#ifdef RUNNER_229
#define run execl
#endif
#ifdef RUNNER_230
#define run execl
#endif
#ifdef RUNNER_231
#define run execl
#endif
#ifdef RUNNER_232
#define run execl
#endif
#ifdef RUNNER_233
#define run execl
#endif
#ifdef RUNNER_234
#define run execl
#endif
#ifdef RUNNER_235
#define run execl
#endif
#ifdef RUNNER_236
#define run execl
#endif
#ifdef RUNNER_237
#define run execl
#endif
#ifdef RUNNER_238
#define run execl
#endif
#ifdef RUNNER_239
#define run execl
#endif
#ifdef RUNNER_240
#define run execl
#endif
#ifdef RUNNER_241
#define run execl
#endif
#ifdef RUNNER_242
#define run execl
#endif
#ifdef RUNNER_243
#define run execl
#endif
#ifdef RUNNER_244
#define run execl
#endif
#ifdef RUNNER_245
#define run execl
#endif
#ifdef RUNNER_246
#define run execl
#endif
#ifdef RUNNER_247
#define run execl
#endif
#ifdef RUNNER_248
#define run execl
#endif
#ifdef RUNNER_249
#define run execl
#endif
#ifdef RUNNER_250
#define run execl
#endif
#ifdef RUNNER_251
#define run execl
#endif
#ifdef RUNNER_252
#define run execl
#endif
#ifdef RUNNER_253
#define run execl
#endif
#ifdef RUNNER_254
#define run execl
#endif
#ifdef RUNNER_255
#define run execl
#endif
#else
void start(const char *command)
{
    run("/bin/sh", "sh", "-c", command, (char *)0);
}
#endif
